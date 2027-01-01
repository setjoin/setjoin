<!-- Detailed DOX reference, moved from AGENTS.md on 2026-09-11. -->
This is a task-selected reference, not an always-loaded rail. Root and local
AGENTS.md govern agent workflows. Domain contracts below remain binding for their
scope; historical status is not permission to implement or enable flags.

# SQL schema, reducers and pgTAP

## Purpose

Authentication, threat processing and mail share one schema, one migration chain and one set of PL/pgSQL reducers. Rust handles protocols and orchestration. Reducers own the atomic database operations for these domains. The [cut record](../docs/guides/SCHEMA_BASELINE.md) binds the last pre-GA tree to the current V001. Larger version numbers in historical notes below refer to that former catalog.

### Security recovery additions (V229/V232)

- V229 introduced restore configuration classification and quarantine. Rust calls
  `restore_config_apply`; it may not duplicate the safe/rotate/quarantine/
  operator-approve catalog. Unknown and encrypted keys fail closed.
- V232 owns the protected audit V3 cutover. Once activated, missing HMAC key or
  a post-cutover non-`v3:` row fails verification; a mutable row prefix cannot
  select the weaker algorithm.

### Upgrade and application recovery

- A new installation creates its own deployment UUID and timeline in
  `installation_identity`. The deployment UUID must match
  `system_config['identity.deployment_id']`. Exchange reads both values
  with `installation_identity_read()`. The baseline has no transactional
  updater or client re-ingestion path.

- [Backup recovery](reducers/README.md#backup-recovery) uses live, unconfined,
  organization-wide `system.upgrade` permission. Only aggregate counts and
  opaque sample IDs leave the recovery context. Registration records the
  verifier's database, restore-list, blob, configuration, protected-key,
  feature-toggle and HMAC checks. The CLI must still verify signed bytes.
  A set must satisfy `createdAt <= now < expiresAt <= createdAt + 24 hours`.
  Replay preserves timestamps and the original recorder. Invalidation is final.
  An isolated restore proof is a separate record with a warning after 90 days.
- Require the post-cut ledger marker and a complete ordered prefix.
  A signed installation records the baseline file digest and release
  identity in `schema_migration_evidence`. Every later signed step
  commits its evidence with the ledger and DDL. Empty evidence does
  not authorize a signed transition. The [recovery procedure](../docs/guides/UPGRADE_RECOVERY.md#schema-lineage)
  preserves the original installation on a mismatch.
- Preserve accepted mail, ordinary attachments and operator restore evidence.
  Only reference-aware GC may reclaim their objects. Use `mailctl backup`
  and coordinated PostgreSQL WAL/PITR for recovery.

- V182 repairs `trg_message_tags_counters` so tag total, unread, and byte counters
  change atomically on every membership add/remove, then backfills existing rows.
  Mailbox quota recovery sums each live message once; it must never sum tag
  counters because a multi-label message would be charged repeatedly.
- [Recovery tests](tests/backup_recovery.pg) exercise clock boundaries,
  authority, replay and rollback. [Role tests](tests/backup_recovery_role.pg)
  check retirement, ownership, grants and FORCE RLS after reload.
- [Retirement assertions](tests/V333__retire_client_ingest.pg) check the active
  catalog. Also run [blob GC](tests/blob_mark_and_sweep_gc.pg), the direct CLI
  predecessor and rollback cases, and the [restore rehearsal](../docs/guides/RESTORE_REHEARSAL.md).

---

## Ownership

This doc owns everything under `sql/`:

- `reducers/` — canonical PL/pgSQL business logic for mail, authentication and other domains. Use `CREATE OR REPLACE FUNCTION` and reload after migrations.
- `dbschema/` — the [ARCH-007 baseline](dbschema/V001__baseline.sql) contains the combined schema, seed and version row. All later changes use forward `V<NNN>__*.sql` migrations. The [Rust schema catalog](../server/crates/schema/DOX.md) embeds those files in numeric order for `mailctl schema` and the `setjoind` version check.
- The [pre-cut Git tree](https://github.com/setjoin/setjoin/tree/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql) preserves historical and archived SQL for audit. Never apply those files to a current installation.
- `tests/` — pgTAP test files (245 files, 2164/2164 assertions green as of 2026-06-30; **arch #4 — Go state machines → reducers** added `tests/migration_orchestrate.pg` (12 — phase FSM transitions, the cursor deep-merge / lost-update guard, error-log cap, BZ048 illegal transition, `migration_recover_stuck` id set), `tests/mdm_device_checkin.pg` (14 — compliance verdicts, grace start/active, jailbreak block→quarantine, OS-below-min action, the full wipe FSM none→pending→acknowledged→executed, atomic UPSERT, BZ052 ownership), and `tests/link_protect_check_and_audit.pg` (10 — safe/malicious passthrough, all-errors-beats-strict, strict-upgrade, audit-row-written-with-final-verdict, sha256 url_hash, scanner attribution, one-row-per-call); **D2 — Task push wiring** added `tests/notify_task_state.pg` (8 assertions — PUSH-ONLY seam: returns current `MAX(tasks.jmap_state)` without bumping; foreign mailbox untouched; empty mailbox returns 0; BZ034 on NULL; **+ real `task:{mailbox}` push captured via `app_notify` — fired once, verbatim event**) and extended `tests/jmap_task.pg` (5→8 — create/update/destroy each fire the `task:{mailbox}` push with the right verbatim event). Theater-proof: deleting the `app_notify` line from `notify_task_state` reds all 5 push assertions while the state assertions stay green; restored. **WAVE 12-B — the SMTP quarantine relocation** added `tests/quarantine_message.pg` (12 assertions) — cross-group quarantine transition + audit + the named notify fix: leaves exactly one quarantine-group tag + NO location tag, writes exactly one `quarantined_messages` audit row, records the REAL `original_tag` (a message a rule moved into Spam records `'Spam'`, not a hard-coded `'Inbox'`), foreign-mailbox/unknown-message no-op via BZ074, default `p_notify=TRUE` pushes on `tag:{mailbox}` once with `state_change`. Mutation-proof: dropping the audit insert fails tests 4-7; dropping the tag swap fails tests 2-3. **WAVE 9 — the DSN-in-trigger relocation** added `tests/scheduled_action_dsn.pg` (15 assertions) — the first-ever coverage of the bounce-DSN path: the trigger now only enqueues a `dsn` action; the handler delivers the byte-for-byte-preserved bounce to the original sender (alias/UPN resolved via `resolve_identity`); idempotent on reclaim; a `deliver()` failure → dispatcher `retry` (NOT a bounce-status rollback); a non-local sender → `permanent_fail`. **WAVE 5 — the JMAP get-envelope seam (`build_jmap_get_response`)** promoted the copy-pasted `{accountId, state, list, notFound}` get-envelope (incl. its `notFound` ownership probe) out of all 9 `jmap_*_get` blocks into ONE tested reducer. `notFound` is now a **found-set diff** (`p_requested` minus the caller's already-owner-scoped `p_found_ids`), so the seam reads no base table and **cannot mis-scope**. This eliminated a drift the copy-paste had already accumulated: 4 of the 9 reducers (`jmap_task_get`, `jmap_addressbook_get`, `jmap_calendar_get`, `jmap_mailbox_get`) probed `WHERE id=x` ORG-WIDE for `notFound`, making a foreign-mailbox id come back as silently-absent-from-`notFound` (a cross-mailbox existence ORACLE + a `list`/`notFound` contract hole — the id was neither returned nor reported not-found). Their `FOR`-LOOPs were already mailbox-scoped, so routing through the diff fixed `notFound` for free. Pinned by `build_jmap_get_response.pg` (11 — envelope shape, NULL⇒null edge, request-order preservation incl. duplicates, empty-list edge, TEXT thread-id shape), GOLDEN-envelope assertions in the 5 byte-identical scoped families (`jmap_email.pg`/`jmap_thread.pg`/`jmap_contact.pg`/`jmap_calendar.pg`/`contact_groups.pg`), and DIVERGENT-id `mk_account` tests in the 4 fixed families (request `[own_id, foreign_id]` from mailbox A where `foreign_id` belongs to B ⇒ assert `foreign_id ∈ notFound`, `own_id ∉ notFound` — these FAIL on the old org-wide probe). Theater-proof: a scratch seam that always reports `notFound=null` went RED on every divergent + golden notFound assertion; restored. The 5 scoped envelopes were verified byte-for-byte identical (old reducers in a scratch DB vs routed, full JSONB diff). Go gateway UNTOUCHED — each site is `SELECT jmap_*_get($1,$2,…)` returning the envelope straight to the wire. **WAVE 4 Phase 3+4** added real `app_notify`-capture push assertions to the highest-value mutating paths (`send`/`deliver`/`transition_message_location`/`jmap_email` destroy-recover/`recall` `recalled`/`scheduled_action_remind` `reminder_fired`+`reminder_changed`/`notify_calendar_state`/`notify_contact_state` — each asserts the push fired, on the right channel, exactly-once where the contract says once, with the right event/state shape) and backfilled 6 genuinely-untested reducers with `tests/content_purge.pg` (10; authorization is route-declared — the in-reducer `admin_role='super_admin'` check was removed (RBAC cut-over); tests cover cross-mailbox hard-delete, litigation-hold SKIP, single audit row), `tests/jmap_identity.pg` (11; the divergent-id ownership case — a foreign mailbox can't update an alias; create/destroy no-ops), `tests/undo_send.pg` (11; cancel pending send action + remove Sent + restore Drafts + delete from outbound_queue AND _hot; BZ021/BZ022), `tests/scheduled_action_enqueue.pg` (8; BZ036 bad-kind, BZ037 missing-fire_at, send dedup-default, owner-scoped cancel), `tests/reminders_get.pg` (9; active = fired ∧ not-dismissed ∧ not-snoozed, each clause + R1 scope), `tests/scim_apply_group_members.pg` (8; SCIM membership set-replace — scim rows owned by the IdP, manual rows preserved). The Phase-4 theater-proof temporarily deleted the `app_notify` call from `notify_state_change` + `notify_calendar_state` and confirmed all 13 push assertions went RED while the state-token assertions stayed green (the capture asserts the real push, not the bump); restored. Also fixed a latent product bug surfaced by the backfill: `content_purge_messages` checked a nonexistent `users.type='super_admin'` → now `admin_role='super_admin'` (the real RBAC column). ; ADR-004 (org-wide directory) reworked `jmap_contact.pg` (gal_search now 10 assertions: org-wide sister-domain union, match-by-alias, match-by-UPN, full address set returned — the prior "excludes other domains" assertion was INVERTED because it encoded the ADR-004 home-domain-fragmentation bug) and `directory_browse.pg` (8 assertions: cross-domain members/search union, address set on the card); the ADR-003 divergent-fixture sweep exposed a masked account-scope bug in `calendar_free_busy_multi` (it probed `users` with a mailbox id) — fixed to a mailbox-existence check, regression-guarded by `calendar_free_busy_multi.pg` (3 assertions); A3 added `calendar_sharing.pg`, `calendar_recurrence_edit.pg`, `calendar_delegate_respond.pg`, `calendar_resource_booking.pg`, `calendar_send_update.pg`; A4 added `contact_groups.pg` (16 assertions, BZ044/BZ045); A5 added `set_vacation.pg` + `auto_reply_internal_external.pg`; ADR-003 step 1 added `account_scope.pg` (8 assertions, divergent + NULL-user cases); ADR-003 step 3 added `_fixtures.pg` (10 assertions self-testing the `mk_account`/`mk_shared_mailbox` helpers)). **ADR-003 fixture invariant:** every `INSERT INTO mailboxes (id, user_id, …)` across the suite now uses **divergent `user_id != mailbox_id`** ids (the entire bug class is masked by coincident ids), either via the `mk_account`/`mk_shared_mailbox` helpers (`tests/_fixtures.sql`, loaded by `scripts/load-test-schema.sh`; user ids from a 70000+ source, mailbox ids from a disjoint 90000+ source) or explicit disjoint literals. The calendar/identity/contact/iTIP/vacation fixtures cover the user-keyed-vs-mailbox-keyed cases; `jmap_calendar.pg`/`jmap_contact.pg` also cover `set_update`/`set_destroy` and `gal_search`. See CONTEXT.md → Account scope.
- `xinchuang/` — Xinchuang certification matrix, single-sourced: `compatibility_matrix.csv` (attested per-engine functional coverage, evidence-ref cell grammar `pass/partial/fail@evidence | untested`; unattested functions omit rows), `engine_capabilities.csv` (sole source of the per-engine feature/security grid, 7 engines × 10 dimensions, all `untested` pending real attestation). `scripts/dev/gen-xinchuang-doc.sh --check <dir>` derives the live reducer universe, `uses_digest`, critical-path table, and unattested complement dynamically from reducer sources; `scripts/guards/check-xinchuang-matrix.sh` guards schema/evidence/liveness/generation/prose with self-test mutation proofs (L2-C5).

[Server instructions](../server/AGENTS.md) cover the Rust gateway and orchestration. The [root instructions](../AGENTS.md) define the project-wide database rules R1–R4.

---

## Local Contracts

### Reducer conventions (non-negotiable)

- One `CREATE OR REPLACE FUNCTION` per file under `reducers/`. Filename mirrors primary function. (Inseparable overload families sharing one function name—such as `rule_protection`, `rule_condition_node`, `rule_conditions_match`, and `apply_rules`—and pre-existing multi-function modules such as `rule_engine.sql` and `rule_engine_or.sql` may co-locate their overloads or tightly coupled compatibility wrappers.)
- Parameter prefix `p_`, local variable prefix `v_`.
- All errors: `RAISE EXCEPTION 'Human message' USING ERRCODE = 'BZ0xx', HINT = '{"type":"slug",...}'::TEXT`. See `docs/reducer-error-codes.md` for the registry (`BZ001`–`BZ031`+).
- Every mutating reducer that touches a mailbox **must** bump `jmap_*_state` in the same transaction via `bump_email_state()`, `bump_tag_mailbox_state()`, etc.
- `p_mailbox_id` (ADR-003; the account-scope param, was `p_account_id`) must appear in every SELECT/UPDATE/DELETE on user-data tables (R1/R3). Never from `req.*`.
- **Never add `NOT NULL` to a function parameter** — use `DEFAULT NULL` for optional params. This is a PostgreSQL forward-compatibility requirement.
- Add or update a pgTAP test in `tests/` for every new or modified reducer.
- Document every reducer in `reducers/README.md` following the contract table template.

### Schema conventions

- V329 and V334 expose the personal Approvals inbox to members who submitted a supported request or have unexpired work assigned directly or through an active role group. Administrative access alone does not qualify. See `tests/approval_capabilities.pg`.
- V328 connects ContactCard writes to the mailbox's address books and to verified personal photo uploads. The original uploader has the quota charge. A different account uploading the same bytes gets a `blob_dedup_uploads` row with forced user isolation. The application can read and insert its own receipts. Role provisioning preserves those limits. Both records cascade on blob deletion. Only a contact reference retains its avatar. See `tests/jmap_contact_photo.pg`.
- V327 reads Task/get assignee names and email through `directory_visible_users(p_mailbox_id)`. Personal and explicit-ID reads stay scoped to the authenticated mailbox. Unassigned, hidden and disabled assignees have null labels. See `tests/jmap_task_directory.pg` under `setjoin_app`.
- V326 defaults the compatibility flag `conditional_access_policies.enabled` to false. A new policy with omitted state or with `state = 'off'` stays off. The trigger still derives the flag from explicit state and recognizes an explicit legacy `enabled = true` insert. Existing rows are unchanged. See `ca_state_migration.pg` and `ca_policy_write.pg`.
- V325 keeps existing domain names valid and accepts ASCII-encoded international top-level labels such as `xn--p1ai`. The new form allows 63 bytes per label and 253 bytes overall. Callers supply ASCII labels. The database checks syntax only.
- The whole schema lives in **`dbschema/V001__baseline.sql`** (one curated `pg_dump`, ARCH-007). New tables/columns are **forward migrations** (`V002+`), never edits to the baseline.
- **等保三级 SoD (三权分立)** — opt-in `feature_toggles` row `dengbao.sod_mode` (default OFF). `V019__dengbao_sod.sql` adds the `admin_role_groups.sod_class` column (system/security/audit/NULL), seeds the 5 split perm rows + the 3 built-in 等保 presets (系统/安全/审计 管理员, each self-validating against its `PermClasses` allow-list), and installs **`trg_sod_exclusion`** (`sod_exclusion_guard()`) on `admin_role_assignments` — the authoritative hard gate: BEFORE INSERT/UPDATE, no-op while OFF (`COALESCE(enabled,false)`), and under ON RAISES `BZ001` if a principal's unexpired assignments would span ≥2 classes. `V020__perm_split_backfill.sql` idempotently backfills the split keys onto umbrella holders (Super Admin → 27 perms; `audit.export` not backfilled). Reducer **`admin_sod_precheck()`** (`STABLE`, read-only) is the OFF→ON enablement gate: it scans `admin_role_assignments` (the single authority axis), returning one mutually-exclusive violation row per subject (`cross_class`/`unclassified_role`/`super_admin_role` [generic, not id=1]/`unclassifiable_perm`). **The `legacy_admin_role` axis was RETIRED by the RBAC cut-over (`V023__drop_admin_role.sql` dropped `users.admin_role`):** there is no enum to be "legacy" against, so the precheck no longer scans `users.admin_role` and never emits a `legacy_admin_role` row. After the full cut-over (V022 dropped `users.write`/`mail.write` umbrella perms; V023 dropped `users.admin_role`) the catalog is **26 perms / 11 builtins**; Super Admin holds 25 perms (AllPermissions minus `users.impersonate`).
- Tables use `BIGSERIAL PRIMARY KEY`; partitioned tables (messages, message_tags, message_trace, mailbox_audit_log) partition by `received_at RANGE`.
- Monthly partitions are created by the **catalog-derived** `create_monthly_partitions(p_months_ahead)` reducer (`reducers/create_monthly_partitions.sql`) — it iterates every RANGE-partitioned `public` parent with a single timestamptz key from `pg_partitioned_table`, so a new month-partitioned table is covered with no list to edit. Called by boot (`startup.EnsureMonthlyPartitions`, owner pool, `(1)` = current+next) and the Go cron `create-monthly-partitions` task (25th, same call). The baseline seeds two partitions (current + next month).
- The test-only `_fixtures.sql` creates both the previous and current audit-table months. Keep both: rolling seven-day test data crosses the month boundary, especially during the first days of a month.
- `messages_default` / `message_tags_default` catch-all partitions exist for safety.
- Per-user isolation (R4) requires authenticated ownership predicates in reducers and gateway queries, plus fail-closed native FORCE RLS on scoped tables. `scripts/guards/check-account-scope.sh` checks reducer use of mailbox scope. The ownership manifest, RLS guards and live matrix verify table coverage. See [database security](../docs/standards/DATABASE_SECURITY.md).
- Triggers follow naming convention `trg_<table>_<action>` / `trg_<function>`.
- **FORCE-RLS scope-helper recipe** — [ARCH-018](../docs/adr/ARCH-018-force-rls-scope-helper-recipe.md) is the canonical write-up (used 8×: `drive_member_role`/`drive_space_owner`/`drive_has_admin_perm`/`drive_user_can_write_regular`, `chat_member_role`, `meeting_member_role`, `chat_hold_active`, `meeting_attendee_role`). A policy on FORCE-RLS table `T` may never subquery `T` (or a table whose policy re-enters `T`) as the invoker — that's `infinite recursion detected in policy`. Resolve it through a `SECURITY DEFINER STABLE` helper owned by `setjoin_worker` (`apply_worker_ownership()`), **always** pinning `SET search_path = pg_catalog, public` (the SECURITY DEFINER search_path escalation foot-gun). The ADR's 8-row table is the reference for which liveness filter (`left_at`/`banned_at`/none) each helper applies and why; do not add a ninth helper (Pillar C) without reading it first. **Arch review #A3/#A6 (2026-07-16):** `drive_user_can_write_regular` (V135) shipped inlining all 3 `drive_member_role` arms verbatim, VOLATILE, app-only EXECUTE, per an undiagnosed "nested DEFINER call silently returns no rows" workaround claim — re-investigated and root-caused as a red herring (the real, reproduced failure is PostgreSQL's `INSERT ... ON CONFLICT` anti-oracle requiring the tentative row to satisfy the table's SELECT policy too, orthogonal to nesting; see the ADR's row-8 postmortem). Now delegates to `drive_member_role`, normalized (STABLE, `apply_worker_ownership` trio). **All 8 bodies now live in `reducers/*.sql`** (`drive_scope_helper.sql`, `chat_scope_helper.sql`, `meeting_scope_helper.sql`), not scattered across migrations — the historical migrations (V114/V119/V120/V125/V126/V127/V129/V133/V135) keep only their original CREATE as a record; reducer reload's fixed-point `CREATE OR REPLACE` wins, so a future pin/logic fix belongs in the reducer source and a forward migration for upgrades.
- **Chat/meet authorize-preamble seam (arch review #A9)** — `chat_require_role(p_channel_id, p_user_id, VARIADIC p_min_roles)` (`reducers/chat_require_role.sql`) and `meeting_require_authority(p_meeting_id, p_user_id)` (`reducers/meeting_require_authority.sql`) single-home the "fetch this user's role, raise BZ163/BZ186 if absent (or, for chat, not one of the required roles)" idiom that was hand-rolled at ~15 chat sites and 13 meet sites. Both return the role (ARCH-018 §5 shape, though neither is an ARCH-018 scope helper — they're app-layer authorize code called BY reducers, same invoker-rights posture as the inline code they replace, never referenced from a policy body) so a caller needing a STRICTER check (e.g. `meeting_set_role`/`meeting_end`'s host-only gate on top of the host/cohost floor) captures the return and compares further. Deliberately NOT swept: sites where the role fetch is FUSED into a larger JOIN pulling other required columns in the same statement (would cost a second round-trip or a second helper), sites reusing the BZ code for a genuinely different predicate (chat_channel.sql's org-default-leave HINT, meeting_create.sql's chat-membership check, meeting_join.sql's banned-participant check), and chat_channel.sql's BZ161 owner/admin-required sites (a different code family, out of this pass's scope) — see each helper file's header comment for the precise boundary.
- **Audit-chain hand-clone parity (arch review #A7)** — `reducers/chat_access_audit.sql` is a hand-transcribed clone of `reducers/drive_access_audit.sql` (writer + verifier, both files), differing only in five documented tokens (table, scope column, action-catalog fn, BZ code, advisory-lock prefix) plus the bare domain word in the RAISE EXCEPTION text. `scripts/guards/check-audit-chain-parity.sh` byte-normalizes both sides (strip comments/whitespace, substitute the documented tokens) and fails if the two clone pairs diverge beyond that — the next pillar's audit-chain clone #3 (Pillar C) inherits this guard for free by matching the same shape, or extends the substitution set with a comment explaining the new legitimate difference. `reducers/audit_write.sql` (the `admin_audit_log` "global" chain, trigger-based — `trg_admin_audit_checksum`) is a structurally different mechanism and deliberately out of this guard's scope, not an oversight.


### Live RLS coverage

[Schema replay](../scripts/guards/sql_schema.py) applies numbered migrations in
order. Table renames carry policies forward. Dropping a table clears its state.
A new table with the same name must establish its own policies. Reconcile changes
with the public catalog on both a fresh load and a real upgrade.

For dynamic policy changes use a literal statement or the supported finite
`FOREACH` and `%I` expansion. Keep reducer write targets explicit in SQL or in
the literal prefix passed to `EXECUTE`. Deriving a table name at runtime requires
a separate caller and catalog check. A COVERED classification cites a literal
pgTAP description and a file with an application role switch. Verify the actual
role at the read or write in the live test, including when a later assertion
checks committed effects as the owner.

- [Denial](../scripts/guards/check-rls-denial.sh) classifies every live FORCE
  target, including a table missing ENABLE. Exercise a second tenant under a
  constrained role. [Ownership](../scripts/guards/check-table-ownership-manifest.py)
  checks the required ENABLE and FORCE pair separately.
- [Allow](../scripts/guards/check-rls-allow.sh) also requires a reducer writer and
  a live write policy. Only the exact paired schema-owner predicate in USING and
  WITH CHECK is excluded. Test the legitimate write as `setjoin_app`. Foreign
  denial alone missed legitimate writes blocked by the V125 meetings and V135
  Drive chunk policies.
- A COVERED entry names a pgTAP file and the assertion text under the constrained
  role. Record PENDING when there is no such proof, including worker-only writes
  with no legitimate app flow. See the [denial list](../scripts/guards/rls-denial-allowlist.txt)
  and [allow list](../scripts/guards/rls-allow-allowlist.txt). Keep the owner
  suites intact and add focused tests. Examples include [Drive](tests/rls_drive_flows.pg),
  [mail](tests/rls_mail_lifecycle.pg), [work](tests/rls_sender_work.pg),
  [Exchange](tests/rls_exchange_assessments.pg) and [photo uploads](tests/jmap_contact_photo.pg).

### Queue failure contract (F1 — enforced by scripts/guards/check-queue-contract.sh)

Every **durable work table** (a table named `*_queue` or `*_jobs` that holds rows a
background worker processes and that can fail) MUST carry the failure contract,
unless explicitly waived:

| Column | Type | Meaning |
|---|---|---|
| `attempt_count` | `int NOT NULL DEFAULT 0` | attempts so far |
| `next_attempt_at` | `timestamptz` | when a deferred row becomes eligible for retry |
| `last_error` | `text` | last failure reason |
| `status` | `text` with a CHECK that includes a **terminal-failed value** | per-queue vocabulary allowed, but a terminal-failed state must exist |

A converged queue's SQL-resident drain calls the shared `settle_job()` reducer
(reducers/settle_job.sql) on each row's outcome to apply capped exponential
backoff → re-queue | terminal | dead-letter + an audit row. Converged queues:
`journal_queue`, `scheduled_actions` (already), `eap_apply_jobs` (Phase 2).

**Waivers** (the only tables exempt; encoded in scripts/guards/check-queue-contract.sh
ALLOWLIST and asserted by tests/queue_contract.pg):

- `outbound_queue` — **read-contract only**. [SMTP settlement](reducers/smtp_outbound_settle.sql)
  owns recipient narrowing and backoff. A bounce schedules a DSN. An unresolved
  body is terminal `uncertain` and requires manual reconciliation. [Claim recovery](reducers/smtp_outbound_recover.sql)
  runs at startup and on every outbound tick. This queue does not call `settle_job`.
  The legacy `drain_outbound_queue` body is migration-owned.
  V151 repairs its NOT-NULL violation by re-pending due rows with
  `next_attempt_at=now()` while preserving the worker-owned attempt count and
  backoff schedule. Test: `tests/outbound_queue_retry.pg`.
- `blob_cleanup_queue` — a GC delay-list (3 columns: blob ref + a `delete_after`);
  no status lifecycle by design.
- `migration_jobs` — a bespoke multi-phase mailbox-import FSM with its own
  recovery (`migration_recover_stuck`); not a retry queue.
- `migration_thread_reconcile_jobs` — a bounded continuation ledger driven
  synchronously by the migration orchestrator after import. Its `state`,
  `attempts`, cursor, and lease fields preserve resumable progress; no
  independently polling worker claims rows, so generic `next_attempt_at` /
  `last_error` scheduling and `settle_job()` do not apply.
- `drive_chunk_gc_queue` — Drive's zero-ref chunk GC delay-list (spec §3.5,
  V114); same posture as `blob_cleanup_queue` — the maintenance worker DELETEs
  the row on every outcome (chunk removed or re-referenced before the sweep
  reached it), no retry/backoff bookkeeping by design.

A NEW `*_queue`/`*_jobs` table that is neither contract-compliant nor on the
waiver list FAILS the build (scripts/guards/check-queue-contract.sh). Add a column, or
add a one-line-justified waiver — do not silently diverge.

### Schema-truth rule (post-collapse — ARCH-007)

The [V001 baseline](dbschema/V001__baseline.sql) comes from the unified
mail and authentication schema through historical V340. Use psql with the
matching SQL tree. V001 resolves canonical reducer dependencies relative to
its own file, installs the seed, binds constraints and triggers and records
version 1. The final fixed-point pass installs every reducer. Changing a
reducer requires the same review and forward delivery as changing DDL.

- **Lineage.** The owner-controlled comment on `public.schema_migrations`
  is `setjoin.schema.v1.771`. Boot requires that marker and the exact
  current ledger. The migration owner may advance an exact prefix under
  lock. Never add the marker to an existing database to bypass refusal.
- **Each migration version is unique.** The [version guard](../scripts/guards/check-no-duplicate-version.sh)
  verifies the active numeric catalog. Forward migrations start at V002.

- **Determinism stays load-bearing.** `check-schema-determinism.sh` double-builds the test DB (`baseline → reducers → fixtures`) and diffs the normalized `pg_dump --schema-only` — proving the loader is deterministic. With the convergence guard gone, this is the surviving schema guard. It is the slowest static check (rebuilds twice); run last.
- **Reducer load is fail-loud — FIXED-POINT iteration, not a topo-sort.** `scripts/reload-reducers.sh` no longer reads any `-- deps:` header — there is no header vocabulary, no bash parser, no regex function→file resolver to maintain, which is what killed the self-cycle bug class (a malformed/prose-leaking header cannot affect the load; nothing reads it). Instead it loads every reducer file in deterministic `LC_ALL=C` path order; a file that fails is retried on the next iteration (a forward reference resolves once its target has loaded, at ANY depth); the loop stops the instant an iteration adds **zero new successes** — that fixed point. Per-`psql` exit classification (under the load-bearing **precondition** `ON_ERROR_STOP=1`, without which a SQL error never raises exit 3) still governs each attempt: **2** = connection blip (parallel-build contention) → bounded inline retry with backoff (orthogonal to the fixed-point loop — a same-file retry, not a cross-file convergence step); **3** = SQL/parse error and any other non-zero → recorded, becomes a fixed-point-retry candidate. Whatever is still failing once the fixed point is reached is fatal — a genuine SQL error and a real dependency cycle are indistinguishable by exit code and don't need to be: both are "still broken after every legitimate retry," reported the same way, **exits non-zero naming the file(s)**. `scripts/load-test-schema.sh` calls `reload-reducers.sh` exactly **once** — the old two-pass wrapper is gone because the fixed point already IS the multi-pass: this script's own first iteration tolerates forward refs the way the old "pass 1" did; its own converged iteration is the gate the way the old "pass 2" was. Do not reintroduce a manual multi-pass wrapper in the caller. A post-load **expected-set ⊆ actual** assertion then cross-checks that every `CREATE [OR REPLACE] FUNCTION` name declared in `reducers/*.sql` (the manifest, e.g. the central `notify_state_change`) is present in `pg_proc`, naming any that are missing. **The two layers are complementary, not redundant:** the per-file exit-code classification is the **primary** fail-loud backstop — it catches *every* `psql` failure, including a trailing-statement error *after* a successful `CREATE` (which the name-manifest cannot see, the function already being present); the manifest is the **cross-check** that catches a function silently **absent** from `pg_proc` despite a clean-looking load (a dropped/skipped file under contention the exit-code path could miss). Net: a reducer-load failure is **fatal and reported at origin**, not deferred to (and disguised as) a `DETERMINISM DRIFT` in the diff guard. The manifest is preferred over a count-floor *for its class* — a partial load with a function absent above a floor would pass green (the silent loss this guards against) — but it is not, by itself, sound against the trailing-statement class; the exit-code path is.
- **CI guards (self-tested, wired into `scripts/test.sh` selftest-first):**
  - `check-no-duplicate-version.sh` — no new duplicate `V<NNN>` in the forward chain.
  - `check-schema-determinism.sh` — deterministic double-build (above).
  - `check-changes-journal-coverage.sh` — static grep + pgTAP runtime gate (offline #3): every `jmap_email_state` bump must have a paired `append_email_change` call (or an allow-listed sentinel); the runtime gate (`tests/journal_coverage_runtime.pg`) asserts a state-bumping txn produces a journal row at the new `state_seq`. Belt-and-braces with the source-text scan: the grep can't see a bump without a journal row introduced by a future JMAP method; the pgTAP catches it at execution time.

### Post-collapse change-management model

- **New schema change = a new forward migration** (`V002__<name>.sql`, then `V003`, …) on top of the baseline. Sequential is fine — solo maintainer, no contention (ARCH-007 D2). Keep migrations idempotent where practical. The baseline itself is **not hand-edited** — re-deriving it from a proven-green build is the only sanctioned way to regenerate it.
- **Reducers stay `CREATE OR REPLACE`** in `reducers/`. The installer and test loader run one fixed-point pass over this directory after applying migrations. Deliver changes to existing installations in a forward `dbschema/V*.sql` migration because `mailctl schema apply` embeds only those migrations. The [delivery guard](../scripts/guards/check-reducer-upgrade-delivery.sh) checks changed function signatures.
- **Owner-run migrations from V002** transfer worker functions using a transaction-local `GRANT CREATE ON SCHEMA`, `ALTER FUNCTION ... OWNER TO setjoin_worker`, and `REVOKE CREATE ON SCHEMA`. Before adding a foreign key under `FORCE RLS` on PG17, use `SET LOCAL ROLE setjoin_worker` and verify `NOT pg_catalog.row_security_active(...)` for the table. [The identity owner migration guard](../scripts/guards/check-identity-owner-migrations.sh) checks these patterns and probes both roles.
- **Seed data.** V001 restores reference rows and sequence state before deferred constraints. Installation identifiers and local timestamps are generated on the new host. Seed changes after the cut use a forward migration.
- **Follow-up done (Wave 11 — `mint`/`mintedScope` twin):** the domain-scope `mint`/`mintedScope` twin-drift was resolved as a pure-Go single-source — the issuance-time `MIN(COALESCE(domain_override, domain_scope))` query now lives once in `shared/permissions.MintDomainScope`; authserver calls it and `resolver_test.go`'s `mintedScope` delegates to it (no SQL literal copied, no lockstep comment). No schema/reducer change was needed.
- **Future re-split:** the artifact-vs-authority lens (CONTEXT.md → *Schema artifact vs schema authority*) is the mechanism if a separate auth team ever forms — per-module forward dirs + CODEOWNERS. Not needed for a solo maintainer.

### Migration numbering

Allocate the next consecutive version after the last active file in `dbschema/`. Each V002+ step runs inside the caller’s transaction and records its version exactly once. The following allocation history belongs to the [superseded catalog](https://github.com/setjoin/setjoin/tree/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema). Its numbers cannot be used as new release floors.

- Early forward migrations included V002–V067 (S/MIME/delivery/welcome-email took V013–V018; the RBAC cut-over renumbered to V019–V024; the S/MIME encrypt/cert-store + verify-default program took **V025–V032**; the RBAC scope-set / OU-scope / access-reviews / admin-protection / bulk-role / audit-hardening / JIT program took **V033–V044**; the **CA-F..CA-3b + offline-mail** program was renumbered to **V045–V066** to land after main's max at merge; **V067** is the `audit_canon` array fix closing a latent main-side hash-chain bug surfaced by the CA reducers; the **approval engine** (engine + RBAC/mail consumers) was renumbered to **V070–V073** to land after the CA chain at merge — `V070 approval_engine`, `V071 rbac_approval`, `V072 approval_requests_nullable_requester`, `V073 approvals_perms`). The chain has since continued (V074–V077 misc fixes; **V078** = `focus_split` — the Focused/Other inbox split: `focus_sender_overrides` table + per-user RLS, `Other` system tag added to `create_system_tags` + backfilled; **V079** = `contact_merge` — a pure reducer-addition bump for Contacts find-&-merge-duplicates: `contact_find_duplicates` + `contact_merge` live in `reducers/jmap_contact.sql` (glob-loaded, no schema change), new error **BZ112** `contact_merge_not_found`); **V080** = `saved_searches` — saved-search folders (named per-mailbox persisted queries a user can re-run): `saved_searches` table (per-mailbox, RAW query stored verbatim) + `saved_search_{list,set,delete}` reducers (`reducers/saved_searches.sql`), empty name/query → **BZ040** (reused, invalidArguments). The table carries a native-RLS backstop (ENABLE+FORCE + per-mailbox policy on the `app.current_mailbox_id` GUC, messages/message_tags shape) — INERT until the prod DSN switches to `setjoin_app`. **V081** = `calendar_event_color` — per-event color (Gmail model: one free-form color per event, NOT an Exchange named-categories master list): `ALTER TABLE calendar_events ADD COLUMN color text` + `jmap_calendar_event_{get,set_create,set_update}` carry the field (stored verbatim, no server-side hex validation — the webmail's `safeColor()` sanitizes on render; a null/absent color inherits the calendar color, unchanged). **V082** = `calendar_event_classification` — per-event privacy (iCal CLASS token): `calendar_events.classification text NOT NULL DEFAULT 'PUBLIC'` (CHECK `PUBLIC|PRIVATE|CONFIDENTIAL`), surfaced to the OWNER as RFC 8984 JSCalendar `privacy` (public|private|secret) in `jmap_calendar_event_{get,set_create,set_update}`. **SECURITY:** a non-`PUBLIC` event is REDACTED for EVERY non-owner shared-calendar viewer — `jmap_calendar_event_get_shared`'s redaction gate now fires on `classification <> 'PUBLIC'` as well as a freebusy grant (title→'Busy', location/description/rrule NULL'd), closing a leak where a `read`-grant viewer saw a private event's full detail. DEFAULT backfill → zero behaviour change; CONFIDENTIAL == PRIVATE for redaction in v1. **V083–V086** = security-toggle seed / retention-tags cascade / primary-mailbox deferred delete / audit-outlives-principals. **V087** = `audit_chain_hmac` — audit chain V3: `audit_row_hash` writes `'v3:' || HMAC-SHA256(row, app.audit_hmac_key)` when the session GUC is set (from `AUDIT_HMAC_KEY` via the pool AfterConnect hook, never stored in the DB), bare sha256 (V2) otherwise; `audit_row_hash_v(p_v3, …)` is the single V2+V3 formula (no drift), `verify_audit_chain` branches per ROW on the stored `'v3:'` prefix so a mixed V2+V3 chain verifies (a V3 row in a keyless session reports invalid, not an error; no backfill — old rows stay V2). ACLs mirror V068. Tests: `tests/audit_chain_v2.pg` (19). **V088** = `notify_decouple` — durable `notify_intents` queue table (no RLS, `eap_apply_jobs`-style infra) + `feature.notify_decouple` toggle seeded OFF; when ON, `reducers/app_notify.sql` writes an intent row instead of the hot-commit `pg_notify`, drained by `internal/notifyjobs` (1s ticker, batched short txns); OFF = byte-identical direct notify. Tests: `tests/notify_decouple.pg` (7). **V089** = `sharing_defaults` — sharing & delegation (spec `retired-docs:superpowers/specs/2026-06-27-sharing-delegation-design.md`): the `sharing_defaults` table (org/OU/group/user default calendar visibility, D2 calendar-only; ENABLE+FORCE latent RLS backstop — broad authenticated read because the (viewer, owner) resolver must see org/OU/group rows; self + `sharing.manage` write), `sharing.read`/`sharing.manage` seeded into `admin_permissions` + the Super Admin array (V073 pattern), and the `sharing.defaults` toggle seeded OFF (D11). New reducers (one file each): `mailbox_delegate_grant`/`mailbox_delegate_revoke` (the spec §2.2 gap — populate the `mailbox_delegates` table `send.sql` already enforces; UNTOGGLED; BZ114/BZ115), `sharing_default_set`/`sharing_default_clear` (auth ladder enforced in-reducer via `admin_effective_authority`, D7 domain-scoped where a domain is derivable — org by owner_ref, group via the group mailbox, user via users.domain_id; OU has no domain axis; BZ116/BZ117), `sharing_default_resolve` (the pure D4 ladder: most-specific-wins user▸group▸ou▸org, most-permissive within a tier, fail-closed 'none'), `calendar_effective_acl` (explicit grant on the owner's primary calendar ▸ toggle gate ▸ ladder ▸ 'none'; viewer=owner → 'admin'). WIRED consumers: `calendar_sharing.sql` (`jmap_calendar_get_shared` + `jmap_calendar_event_get_shared` list the owner's PRIMARY calendar at the resolver level when the toggle is ON — same Busy-redaction contract; OFF = the LEFT JOIN degrades to the original inner join, byte-identical) and `calendar_freebusy.sql`/`calendar_freebusy_multi.sql` (personal targets gated through `calendar_effective_acl` when ON — 'none' → empty `intervals`, shape preserved; rooms/equipment/shared mailboxes stay org-open; OFF = the recorded org-open behavior). Errors **BZ114–BZ117** (registered in `docs/reducer-error-codes.md` + `reducererr`). Tests: `tests/mailbox_delegate_{grant,revoke}.pg`, `tests/sharing_default_{set,clear,resolve}.pg`, `tests/calendar_effective_acl.pg`, `tests/sharing_resolution_matrix.pg` (the spec §5 worked example EXACTLY + the toggle-OFF byte-identity pins for all wired reducers). Gateway surfaces: `internal/user/sharing.go` (`/me/sharing*`) + `internal/admin/admin_sharing.go` (`/admin/sharing/*`, `sharing.read`/`sharing.manage`-gated). **V090** = `mailbox_delegates_rls` — the V089 deferral closed: ENABLE+FORCE latent RLS backstop on `mailbox_delegates` (native-RLS W7 follow-up). Two policies: read = mailbox OWNER (either GUC convention — `app.current_user_id`, or `app.current_mailbox_id` translated to the mailbox's owning user for the jmap CallScoped paths) OR the DELEGATE the row names (viewer-scoped — send-as identities, Calendar/delegateList, MailTips, the `jmap_mailbox_get` shared-tag join); write = owner only. Fail-closed with no GUC. The Go raw-SQL readers are delegate-side/cross-mailbox-for-one-user and ride `workerPool` (BYPASS; `jmap/mailtips.go`, `jmap/identity.go`, `jmap/calendar_a3.go` moved to `h.workerPool`; `user.NewSharingHandler` constructed on `workerPool.Pool` — which also covers its `sharing_defaults` reads + the grant/revoke reducer calls; `admin_sharing.go` was already there). `mailbox_delegates` joined `scripts/guards/check-rls-coverage.sh`'s table set (5 classified allowlist entries; selftest extended). Tests: `tests/rls_mailbox_delegates.pg` (18 — force-state, owner via both GUCs, delegate sees only rows naming them, third-party zero, fail-closed, foreign/delegate INSERT 42501 + no-op foreign DELETE, owner grant/revoke live, superuser non-vacuity).
- **V002 — `link_protect_audit.message_id DROP NOT NULL`** (RLS-flip W0; retires the ARCH-007 completion-pass hand-edit of the frozen V001 — V001 restored to its clean dump, the nullability change carried forward through the proper path). Net loaded schema unchanged.
- **V004 — `rls_enable` (native-RLS enforcement-flip W6 — THE FORCE FLIP). The first FORCING migration.** `ENABLE`+`FORCE ROW LEVEL SECURITY` on `public.messages` AND `public.message_tags` (the partitioned PARENTs — W1a confirmed parent-FORCE governs the whole hierarchy via-parent), turning the V003 policies LIVE. After a fresh load, force-state is `t/t` for both parents (the precondition the W6 proofs assert). **No-op for the current runtime identity:** a superuser/owner bypasses RLS even under FORCE, so the dev/test `mail` connection + the existing pgTAP suite + the DB-gated Go tests stay green (full suite 116 files / 1049 tests PASS under FORCE). RLS becomes LIVE only when the gateway's `DB_DSN` switches to the non-owner `setjoin_app` role — the user's separate **hand-authorized deploy gate** (see `docs/standards/DATABASE_SECURITY.md` → "Deploy gate" + `scripts/provision-roles.sql` header). FORCE (vs ENABLE-only) is chosen so production state == the proofs' tested state, and is a zero-cost fail-closed belt against owner-level DML without a GUC. Proven by `tests/rls_jmap_reducers.pg` (real jmap_email_get/query as setjoin_app, RLS load-bearing via GUC/arg desync), `tests/rls_smtp_delivery.pg` (worker BYPASSRLS delivery vs app fail-closed), and `mailserver/internal/imap/imap_isolation_test.go` (the IMAP-handler dual-tenant proof — drives the REAL handlers as setjoin_app under FORCE, non-vacuity by RLS-off control).
- **V003 — `rls_policies` (native-RLS enforcement-flip W2). Was INERT; ENABLEd by V004.** Creates the `messages` + `message_tags` RLS **policies** + a covering index. (V003 itself does NOT `ENABLE`/`FORCE` — that is V004/W6; through W2–W5 a fresh load had ZERO forced tables; **after V004 both parents are forced**.) Contents:
  - **Covering index** `messages_mailbox_covering_idx ON public.messages (received_at, id) INCLUDE (mailbox_id)` — partition key first (pruning) + the FK join key, INCLUDE `mailbox_id` so the message_tags EXISTS probe is index-only (no heap fetch). On the partitioned parent this cascades to every partition.
  - **`messages` policy** (`messages_tenant_isolation`, FOR ALL TO public, USING + WITH CHECK): `mailbox_id = (SELECT NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint)`. The `(SELECT …)` scalar-subquery form is REQUIRED — the planner hoists it into an **InitPlan** (evaluated once per query, not a per-row volatile `current_setting()` that degrades to a seq scan). `NULLIF(…, '')::bigint` is **fail-closed**: an unset/empty GUC → NULL → no row qualifies (and no `''::bigint` cast error).
  - **`message_tags` policy** (`message_tags_tenant_isolation`, FOR ALL, USING + WITH CHECK): **EXISTS-against-messages** (fork 2 resolved — `message_tags` has NO `mailbox_id` column, so its tenant is derived from the underlying MESSAGE, the SOURCE OF TRUTH; NOT a denormalized copy, which would add a "the copy stays in sync" security-load-bearing invariant). Keyed on the FK `(message_id, received_at) → messages(id, received_at)` with the same InitPlan GUC on `messages.mailbox_id`. A tag-row's visibility follows the underlying message's owner, so it composes with the `messages` policy. Both predicates pay the probe; the covering index makes it index-only.
  - Policies are on the **PARTITIONED PARENT** only (fork 6 / W1a `rls_partition_via_parent.pg`: parent ENABLE+FORCE+policy governs the whole hierarchy on the via-parent path — the only path the gateway/reducers use; they always name `FROM messages`, never a leaf).
  - **WHY both USING and WITH CHECK** (the WITH-CHECK-omission risk): under FORCE a policy with no WITH CHECK default-DENIES every write. The proof slice only validated SELECT; W2 must make the write-path survive FORCE — so WITH CHECK is written explicitly on both tables.
  - Validated by **`tests/rls_policies.pg`** (15 assertions) — ENABLE+FORCEs RLS on the REAL `messages`/`message_tags` INSIDE a `BEGIN…ROLLBACK` (transactional DDL → rolled back → production stays RLS-disabled), `SET LOCAL ROLE setjoin_app` (the REAL NOSUPERUSER/NOBYPASSRLS runtime role; superuser+owner both bypass RLS): GUC=A→A's 2 messages + tags only, 0 of B's; GUC=B mirror; empty GUC→0 fail-closed; WITH CHECK write-path (own-mailbox INSERT lives, foreign-mailbox INSERT + foreign-message tag both raise 42501); and the **perf-shape** (the GUC scalar-subquery is an **InitPlan** → evaluated once per query, not a per-row volatile `current_setting()`). Perf-shape asserts ONLY the InitPlan fact — it does NOT assert "no Seq Scan on messages" or covering-index use: on the 3-row fixture the planner legitimately (and post-ANALYZE, deterministically) seq-scans the message partitions, and `ILIKE '%Seq Scan on messages%'` also matches benign partition names — that made the old check a stats-dependent flake + a wrong proxy (a non-volatile InitPlan filter still rides a seq scan on tiny tables). The covering index's existence is asserted; whether the planner *uses* it at scale is a pooled/prepared **bench** question (fork 2's "measure on a realistic bench"), not a unit-test invariant.
- Files must be idempotent when possible (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `ON CONFLICT DO NOTHING`, `CREATE OR REPLACE FUNCTION`).
- **V005–V007** — intermediate forward migrations (details tracked in per-migration files; referenced here to confirm the counter is V002–V016 live).
- V069/V070 are the redesign wave-1 backend migrations.
- V073/V074/V075 are bug-recovery migrations fixing missing tables/functions found during pgTAP repair.
- V076 collapses `mailboxes.type` to `personal`-only (satellite-table role model).
- V077 introduced `user_app_entitlements` and the original [B8 entitlement checks](#app-entitlements-b8).
- V078 adds `messages.list_id` column, `normalize_list_id()` IMMUTABLE helper, partial index `messages_mailbox_list_idx`, and `feature.newsletter_bundles` toggle (B5.1). Also drops old deliver()/import_message() overloads that lacked the `p_list_id` parameter.
- The historical V080 cutover populated scheduled actions once and removed the timer side channel and three older cron entry points. Current installs start at V001 and [remove that backfill in V005](#v005-retired-entry-points) without running it.
- V081 (Track A — read-receipt privacy) adds `user_notification_prefs.read_receipt_policy TEXT NOT NULL DEFAULT 'ask' CHECK (read_receipt_policy IN ('ask','always','never'))` and the STABLE `get_read_receipt_policy(p_user_id)` resolver (reads the global `device_fingerprint IS NULL` row, default `'ask'`). The reducer `send_read_receipt()` enforces it as a hard gate (see Outbound sending).
- V082 (A1 — compose parity) adds `user_signatures.default_for TEXT NOT NULL DEFAULT 'none' CHECK (default_for IN ('new','reply','both','none'))` — the new-vs-reply default discriminator. The atomic single-role flip is the `set_signature_default` reducer (see User signatures). The `user_signatures` table is **migration-only** (frozen homes V051 = CREATE TABLE, V082 = this column); it has no `schema/` mirror (see D1 — the hybrid was deferred because V051 is a bare CREATE TABLE that would collide on fresh load), so it is not a convergence target.
- V083 (A2 — triage parity + Archive + LINK-PROTECT egress) adds: `messages.flag_due_at`/`flag_reminder_at` (follow-up flag instants; only flag_reminder_at fires) + partial reminder index; the `quick_steps` table (per-mailbox action macros) loaded by `reducers/quick_steps.sql` (`quick_step_{list,set,delete,apply}` + the `quick_step_action_allowed` allowlist guard, errors `BZ040`–`BZ043`); and `outbound_queue`/`outbound_queue_hot.forward_unwrap_links BOOLEAN` (set by `apply_action`'s `forward_to` branch; the Go egress un-rewrites link-protect redirects on forward — `linkprotect.UnwrapMessageBody`). The Archive **view** is read-side only: `jmap_email_query`'s `inArchive` filter (no location-group tag); `jmap_email_set_update`/`jmap_email_get` carry the `flagDueAt`/`flagReminderAt` patch+projection. R4 is by `p_mailbox_id` propagation (no native RLS), consistent with the repo's DATABASE_SECURITY model.
- V084 (A3 — calendar Outlook parity) widens two CHECK constraints: `calendar_acls.permission` gains `'freebusy'` (the Outlook "Free/Busy only" sharing level — title/location/description redacted in the shared-read path), and `mailbox_delegates.permission` gains `'manage_calendar'` (lets a delegate respond to meeting requests on a manager's behalf without full_access). Both constraints are dropped-by-name and recreated with the full widened value set (preserving the existing values, including `mailbox_delegates`' `'read'`). Loads the A3 reducers `calendar_sharing.sql` (shared reads + share CRUD), `calendar_recurrence.sql` (occurrence/following/series edit), and adds `jmap_calendar_resource_list` + `jmap_calendar_event_send_update` + the `p_on_behalf_of` arg on `jmap_calendar_event_rsvp`. **Bug class fixed alongside (pre-existing, account-scope-is-a-mailbox-id confusion — see CONTEXT.md → Account scope and ADR-003):** the account-scope param (named `p_account_id` at the time of this A3 fix; renamed to `p_mailbox_id` in ADR-003 step 2 — current names used below) is the caller's **primary mailbox id** (`parseAccountID`), never a `users.id`. Several reducers wrongly scoped ownership by `mailboxes.user_id = p_mailbox_id`, which matches zero rows in production and silently breaks the feature. Fixed: `calendar_itip.sql` (`jmap_calendar_event_rsvp` ×2, `calendar_send_invite`, and the latent NULL-guarded `calendar_process_itip_reply`/`_cancel` predicates → `mb.id`/`id = p_mailbox_id`); `calendar_freebusy.sql` (`calendar_check_conflict` + `calendar_book_resource` — rooms are **org-shared**, never owned by the booker, so the per-calendar ownership coupling is dropped; auth is now an R1 caller-mailbox existence check `mailboxes.id = p_mailbox_id` + the calendar's own existence, with booking governed by `booking_policy`); `jmap_contact.sql` (`gal_search` resolves the searcher's domain by `mb.id = p_mailbox_id`); `jmap_identity.sql` (`jmap_identity_set_update` scopes the alias by `m.id = p_mailbox_id`); `jmap_calendar.sql` (`set_destroy` scopes the delete to the already-validated `v_cal_id`; `set_update`'s state bump scopes by `mailbox_id = p_mailbox_id`). Regression-guarded by divergent-id pgTAP fixtures.
- V085 (A4 — personal contact groups) adds `contact_groups` + `contact_group_members` (mailbox-owned named recipient lists; see `schema/011_contacts.sql`) and the `jmap_contact_group.sql` reducers. Errors BZ044/BZ045.
- V086 (A5 — Out-of-Office parity) adds `vacation_settings.body_external` / `body_external_html` (separate reply body for senders outside the org) and `external_audience TEXT NOT NULL DEFAULT 'all' CHECK (IN ('all','contacts','none'))`. Idempotent (`ADD COLUMN IF NOT EXISTS` + named-constraint guard) because the same columns also ship in `schema/020_vacation.sql` for the fresh-load path. Loads the `set_vacation.sql` reducer (`set_vacation`/`get_vacation`). R4 by `p_mailbox_id` propagation (no native RLS) — consistent with V083. Errors BZ046 (invalid audience) / BZ047 (start>end). `deliver()` (`deliver_group_vacation.sql`) now selects the internal vs external body by sender locality and ENFORCES every `external_audience` value: `none` suppresses external replies, `contacts` replies only to external senders in the OWNER's address book (`contacts`⋈`addressbooks` by the owner's `mailbox_id`), `all` replies to every external sender.
- V087 (ADR-004 Half A — SSO sync_source) widens the `users.sync_source` CHECK to accept `'sso'` (federated JIT-provisioned users); see `docs/adr/ARCH-004-directory-org-scope.md`. (authserver-side change; listed here because it lives in the mailserver migration tree.)
- V088 (ADR-004 §3 — address-aware identity seam) loads the `resolve_identity.sql` reducer (`resolve_identity(p_address) → (user_id, primary_mailbox, domain_id)`; users.email ∪ aliases.email ∪ ad_upn, enabled-only). The calendar reducers (`calendar_sharing`/`jmap_calendar`/`calendar_itip`) call it so an owner/delegate/attendee/share-grantee addressed by an alias or UPN resolves — same bug class as ADR-004 Half A. Pure additive function load (CREATE OR REPLACE; no schema change). The calendar reducers are loaded earlier (V001/V084) but bind to `resolve_identity` at runtime via plpgsql late-binding, so order is safe.
- Archived V089 normalized stored identity addresses in `users.email`, `aliases.email` and `users.ad_upn`. It trimmed Unicode whitespace, folded ASCII uppercase letters and aborted on collisions. Display-name handling belongs to the input boundary. Keep the historical backfill archived. V317 drops `fold_stored_address(text)` without rewriting stored values. It also retires `greylist_prune()`, `prune_saml_assertions()` and `get_mailbox_delegates(bigint)`. The cron catalog uses `prune_greylist_entries()` and `purge_saml_assertions()`. Compose obtains delegated accounts from the JMAP session.
- V090 (Wave 8 — invariant DB backstops) ships exactly where verification proves a CHECK/trigger never fires on a legitimate state (CONTEXT.md → *State invariant vs transition invariant*; plan `2026-06-18-reducer-invariant-db-backstops.md`). Two parts. **(a) Non-negative FLOOR CHECKs** on `mailboxes`: `mailboxes_used_bytes_nonneg CHECK (used_bytes >= 0)` + `mailboxes_sending_sent_today_nonneg CHECK (sending_sent_today >= 0)` — STATE invariants (true of one row in isolation; the reducer already clamps decrements via `GREATEST(0,…)`, so the floor is never legitimately crossed) that catch a decrement-underflow bug on a future direct-SQL path. Idempotent (drop-by-name-if-exists then add, in a guarded `DO`); NOT NULL-safe (columns pre-exist). **There is deliberately NO ceiling CHECK** — see the quota note in "Inbound delivery" below. **(b) Read-receipt `never` guard trigger** `read_receipt_never_guard` (`BEFORE INSERT ON read_receipts`, fn `trg_read_receipt_never_guard`): a direct `INSERT INTO read_receipts` bypasses `send_read_receipt()`'s privacy gate, so the trigger re-derives the recipient policy via the **MAILBOX chain** (`NEW.message_id → messages.mailbox_id → account_scope(mailbox_id).user_id → get_read_receipt_policy(user_id)` — mailbox-keyed, alias-proof, NOT keyed on `recipient_email`/any address/`resolve_identity`) and **RAISEs `BZ073` ONLY when policy = `never`** (the one value decidable from the row alone — the row has no consent column, so `ask` is undecidable and must NOT be over-blocked). **Fail-open** on an unresolvable message/mailbox/user (the reducer is the primary gate; the trigger is the direct-INSERT backstop). `send_read_receipt()`'s legitimate inserts (only `always` / `ask`+consent, i.e. policy≠`never`) always pass. Tests: `tests/quota_floor.pg`, `tests/read_receipt_backstop.pg`. `CREATE OR REPLACE` fn + drop-and-create trigger ⇒ replay-safe. No Go change.
- V091 (WAVE 9 — move the DSN-in-trigger misplacement; plan `2026-06-18-trigger-families-dsn-misplacement.md`) relocates the ONE genuine logic-misplacement in the trigger layer. `trg_outbound_queue_dsn()` (`schema/013_queues.sql`) used to fire AFTER UPDATE on `outbound_queue` when `status→'bounced'`, hand-build an RFC 5322 multipart/report DSN in SQL string-concat, look up the sender mailbox, and call `deliver()` (the heaviest reducer) SYNCHRONOUSLY inside the Go egress worker's bounce-setter txn — no retry, no idempotency, ZERO pgTAP. A `deliver()` raise rolled back the bounce-status UPDATE → the dead message requeued forever. **The move (B0):** a new **`dsn` `action_kind`** (`action_kind` has NO CHECK → no column migration). The trigger SHRINKS to a single `enqueue_scheduled_action('dsn', now(), {queue_id}, NEW.mailbox_id, 'dsn:'||id)` — no MIME, no `deliver()`, no rollback risk. The new handler **`scheduled_action_dsn`** (`reducers/scheduled_action_dsn.sql`, `-- deps: deliver, resolve_identity`) does the sender resolution (via the ADR-004 **`resolve_identity`** seam — address-aware, so an alias/UPN sender still gets their bounce; a non-local/unknown sender → `permanent_fail`, formerly a silent swallow) + the **byte-for-byte-preserved** MIME build + the `deliver()` call (to the sender's PRIMARY mailbox email — NOT the raw `from_addr`, which `deliver`'s own recipient resolution can't match for a UPN), now async + retried + crash-reclaimable. **Idempotency:** a deterministic DSN Message-ID (`<dsn-‹queue_id›@mailserver.local>`) "already delivered?" guard + `dedup_key='dsn:'||queue_id` make a post-crash reclaim a no-op (no double-bounce). The kind is gated by two CREATE-OR-REPLACE edits: the IN-list in `enqueue_scheduled_action` and the switch in `run_scheduled_action`. **The bounce STATUS write stays synchronous** (the Go worker commits `status='bounced'` independently; the trigger only enqueues, in the same txn as the status — fine); only the bounce EMAIL defers (≤1 min, @every-1m dispatcher). The dispatcher's fail-safe (BZ036 on unknown kind → retry → terminal failed) covers a malformed `dsn` too. **Schema/migration duality:** the trigger FUNCTION is edited in `schema/013_queues.sql` (fresh-load path via V001) AND V091 `CREATE OR REPLACE`s it + loads the handler reducer + re-loads the enqueue/dispatch reducers (existing-DB path) — both converge on the shrunk trigger. No Go change (the egress worker keeps setting `status='bounced'` unchanged). Test: `tests/scheduled_action_dsn.pg` (15). **Deferred-with-rationale (NOT done; LOCKED P1-only):** **P2** (merge the three `config_changed` NOTIFY triggers — `trg_auth_methods_notify`/`trg_feature_notify`/`trg_system_config_notify`) is rejected: their JSON payload shapes are DELIBERATELY different (`{slug,enabled}` vs `{enabled}` vs `{encrypted}`) and consumers (`auth/chain.go`, `shared/toggle`, authserver `saml_sp.go`/`oidc_rp.go`) key off the differences — a merged trigger is lossy / a real regression. **P3** (a mailbox-provision orchestrator over the three AFTER INSERT triggers `mailbox_create_folders`/`mailbox_create_tags`/`mailbox_quota_defaults`) is rejected: PG fires them in trigger-name = alphabetical order, verified benign (quota runs last, depends on nothing) — an orchestrator changes firing semantics for no benefit. **P4** (a blanket `set_updated_at()` BEFORE UPDATE trigger on the 18 `updated_at` tables) is deferred: verified behavior-neutral (zero writers set a non-`now()` `updated_at`) but a modest consistency win against 18 CREATE TRIGGERs — append if a future grill upgrades it. **P5** (`trg_<table>_<action>` naming on the ~30% of off-convention triggers) is cosmetic, deferred. **Out-of-scope follow-up spotted (NOT fixed here):** `create_system_folders`/`create_system_tags` still branch on `mailboxes.type='journal'`, but V076 collapsed `mailboxes.type` to `'personal'`-only — the journal branch is now DEAD code. Record as a separate cleanup; do not fold into a DSN migration.
- V092 (WAVE 12-B / go-translator Cand 4, PIECE 2 — thin the SMTP inbound quarantine translator; plan `2026-06-18-gotranslator-thin-imap-smtp.md`) loads the new **`quarantine_message()`** reducer (`reducers/quarantine_message.sql`, `-- deps: get_tag_id, tag_message, notify_state_change`). `smtp/inbound.go processQuarantine` previously hand-rolled the folder-move + audit insert in FIVE non-atomic pool statements (resolve mailbox, look up Inbox tag id, look up Quarantined tag id, DELETE the Inbox `message_tags`, INSERT the Quarantined `message_tags`, INSERT the `quarantined_messages` audit row) — a partial failure left a message half-quarantined, and it emitted NO push so the webmail never saw the quarantine until refresh. The reducer owns the **cross-group** triad in ONE txn: remove the message's REAL `location`-group tag(s) + add the `Quarantined` (`quarantine`-group) tag + write ONE audit row. NOT `transition_message_location` (that swaps WITHIN `location`); quarantine crosses groups, so it gets its own seam. **R3:** resolves the `Quarantined` tag + the message IN `p_mailbox_id`, so a foreign mailbox no-ops with **BZ074** (`quarantine_target_not_found`/`quarantine_message_not_found`) — no tag swap, no audit row. **Fix (original_tag accuracy):** records the message's actual current location (falls back to `'Inbox'` only when it has none), not the Go's hard-coded `'Inbox'` even when a rule had already moved it. **Decision 3 (named fix):** `p_notify` (DEFAULT TRUE) PERFORMs `notify_state_change(p_mailbox_id, <Quarantined tag id>)` so the client learns of the quarantine (the missed-bump class); `p_notify=FALSE` is the behavior-preserving fallback. The Go side shrinks to resolve-mailbox + one `SELECT quarantine_message($1,$2,$3,$4,$5)`. No schema change (the `quarantined_messages` table + `quarantine` exclusive-group already shipped in `schema/033_quarantine.sql`); `\i ../reducers/quarantine_message.sql` is the existing-DB twin of the fresh-load reducer glob. Test: `tests/quarantine_message.pg` (12).
- **V107 — `push_dispatch`** (mail push, QoL #9 + #10b). Creates `push_intents` (the mail-push queue: `mailbox_id`, `message_id`, `received_at`, `status` {pending|done|failed}, `attempts`, `next_attempt_at`, `last_error`; UNIQUE `(mailbox_id, message_id)`; NO RLS — read/written ONLY by the BYPASSRLS `pushjobs` worker + the privileged `deliver()` txn, matching `scheduled_actions`/`notify_intents`). Seeds `feature.mail_push` OFF. `deliver()` (step 14, in `deliver_group_vacation.sql`) enqueues one intent per delivered message when the toggle is ON, the message did NOT land in Spam, and the thread isn't muted (idempotent via the UNIQUE). New reducer `push_should_notify(p_mailbox_id, p_message_id, p_received_at)` (`reducers/push_should_notify.sql`, pure read, no state bump) — the worker's policy gate: consults `user_notification_prefs` (push_enabled; mail_notifications 'off'→never / 'important'→VIP-only; DND window `dnd_start`/`dnd_end`/`dnd_days` bitmask, timezone-aware via the user's default calendar tz, else UTC), the Muted tag, and `vip_senders` (V106, sibling unit — referenced, NOT recreated; a VIP sender notifies even in 'important'). Test: `tests/push_should_notify.pg` (9 — the off/important/all × VIP/non × DND in/out × muted matrix + no-prefs default; TZ-hermetic). Does NOT re-alter the `push_devices` provider CHECK — `'hms'` + `device_public_key` already shipped in **V074**. Dispatch transports live in `shared/push`; the worker is `internal/pushjobs`.
- **V110 and V334 approval consumers.** V110 introduced HR leave and expense requests. V334 retires both as live consumers. The historical release applied the forward migration when upgrading. See [Approval governance](#approval-governance).
- **V008 — `email_address_policy`** (Conditional Email Address Policy engine). Creates: `cjk_surname` (curated authoritative surname readings, longest-match; 25 seed rows), `cjk_pinyin` (per-codepoint toneless pinyin, populated by V009), `email_address_policies` (org-global policy table: `priority`, `name`, `enabled`, `overwrite_directory_address`, four ANDed `cond_*` columns, `primary_template`, `additional_templates`, `duplicate_resolution`), `eap_apply_jobs` (async bulk-apply job queue: `policy_id`, `status`, `total`, `applied`, `error`). Adds `users.address_policy_enabled` (per-recipient opt-out, default `true`). Seeds `feature.email_address_policy` toggle (DEFAULT OFF). No native RLS (secured like `conditional_access_policies` — org-level admin data, not per-mailbox user data).
- **V009 — `cjk_pinyin_seed`** (generated). Populates `cjk_pinyin` with one toneless reading per CJK codepoint sourced from the `go-pinyin` Unihan-derived dict. Generated by `shared/cmd/genpinyin`. Not hand-edited.
- **V010 — `rbac_p1_presets`**. Seeds 2 built-in `admin_role_groups`: **Compliance Admin** (`compliance.read/write`+`audit.read`) and **Global Reader** (all 8 `*.read` perms), `is_builtin=true`, global scope. Idempotent (`WHERE NOT EXISTS` on the UNIQUE name). Backs the P1 role-group editor. Test: `tests/V010__rbac_p1_presets.pg`.
- **V011 — `backfill_admin_role_assignments`**. A one-time forward backfill: every `is_admin` user with a named `admin_role` and no assignment got the matching built-in role group (super_admin→Super Admin, user_admin→User Admin, auditor→Audit Reader, read_only→Global Reader), so granular admins resolve to non-empty perms. It ran (in version order) while `users.admin_role` still existed; **`V023__drop_admin_role.sql` later DROPPED that column** — governed `admin_role_assignments` is now the single authority axis and the backfill is permanently inapplicable. Idempotent. Test: `tests/V011__backfill_admin_role_assignments.pg` is now a tombstone (asserts the source column is gone and the target table survives).
- **V012 — `write_perms`**. Seeds 2 sensitive granular write perms into `admin_permissions`: `mail.write` (mail-flow config, deprecated umbrella, later removed by V022) and `identity.write` (auth/directory config), and appends both to the **Super Admin** preset (idempotent). Backs the write-authz sweep that gates every admin WRITE route on a granular write perm. Test: `tests/V012__write_perms.pg`. (Perms at V012: 23; after V019 SoD split: 28; after V022 umbrella drop: 26.)
- **V013 — messages S/MIME verdict columns** (`smime_status`, `smime_signer_email`, `smime_signer_cn`, `smime_issuer_cn`) + `feature.smime_verify` seed (OFF) + drop of the prior 28-arg `deliver()` overload. Phase A of the S/MIME signature-indicator program; gated OFF by default, fail-open.
- **V014 — `sign_smime` on `outbound_queue` + `outbound_queue_hot` (appended; `drain_outbound_hot` SELECT * alignment) + drop of the prior 16-arg `send()` overload. Phase C (outbound S/MIME signing). REVERSED by V016** (Phase D re-homed signing to the EmailSubmission/set handler).
- **V015 — `smime_trust_anchors` admin trust store (per-tenant `domain_id`; composite `(fingerprint, domain_id) NULLS NOT DISTINCT` unique). Phase B.** Per-tenant/deployment-wide inbound-verify trust store; hot-reloaded on `smime_trust_changed` pg_notify.
- **V016 — removes the now-dormant worker-side S/MIME signing plumbing (Phase D3).** Drops `sign_smime` from both `outbound_queue` + `outbound_queue_hot` (matched order, preserves the positional `drain_outbound_hot SELECT *`), the 17-arg `send()` overload, and the old 3-arg `jmap_email_submission_set` overload. Phase D re-homed S/MIME signing to the `EmailSubmission/set` Go handler.
- **V017 — `delivery_attempts`** (Phase 2a outbound delivery inspector). Append-only per-recipient/per-attempt outbound delivery log written best-effort by `OutboundWorker` outside the delivery txn; adds `message_pk` to `outbound_queue`+`_hot`; RLS FORCE'd with the read path enforcing ownership by the `mailbox_id` JOIN. Tests: `tests/delivery_attempts.pg`, `tests/send_message_pk.pg`.
- **V018 — `welcome_email_config`** (welcome-email-on-mailbox-creation). Org-level welcome-email config (subject/body template, enable toggle); fired on interactive create (admin + SCIM), suppressed for bulk. See `retired-docs:superpowers/specs/.../welcome-email`.
- **V019 — `dengbao_sod`** (RBAC SoD / 三权分立; was V013 pre-merge). Adds `admin_role_groups.sod_class` column + seeds 5 split perm rows + 3 等保 presets + `dengbao.sod_mode` toggle + `trg_sod_exclusion` trigger. Test: `tests/V019__dengbao_sod.pg`.
- **V020 — `perm_split_backfill`** (was V014). Idempotently backfills split keys onto umbrella holders (Super Admin → 27 perms; `audit.export` not backfilled). Test: `tests/V020__perm_split_backfill.pg`.
- **V021 — `granted_by_nullable`** (RBAC cut-over; was V015). Makes `admin_role_assignments.granted_by` nullable so system/SSO grants can be written with `NULL` `granted_by` (no human actor). Idempotent (`IF EXISTS`). Test: `tests/V021__granted_by_nullable.pg`.
- **V022 — `drop_umbrella_perms`** (RBAC cut-over; was V016). Drops `users.write` and `mail.write` from `admin_permissions` and removes them from every role group's `permissions` array. All routes previously gated on these umbrellas were already re-gated on granular split perms before this migration ran. `AllPermissions` ⇒ 26; Super Admin ⇒ 25. Test: `tests/V022__drop_umbrella_perms.pg`.
- **V023 — `drop_admin_role`** (RBAC unification cut-over, LAST step; was V017). Drops `users.admin_role` and its `users_admin_role_check` constraint after every read of the enum (`Claims.AdminRole`, the `role` JWT claim, all `users.admin_role` SELECTs across authserver/mailserver/shared) was removed. **Governed `admin_role_assignments` is now the single authority axis**; the JWT carries no `role` claim, `/auth/me` + the JWT mint derive `is_admin` from an unexpired assignment, impersonate rank derives from the governed Super Admin group (id 1), and `admin_sod_precheck` dropped its `legacy_admin_role` axis. **`users.is_admin` is RETAINED** (authn context: `Claims.IsAdmin`, impersonate defense-in-depth, `auth_policy.sql` param). Idempotent (`IF EXISTS`). Test: `tests/V023__drop_admin_role.pg`.
- **V024 — `sod_exclusion_perm_span`** (was V018). Fixes the SoD trigger to also reject roles whose permissions span ≥2 exclusive 等保 classes (plugs the Super Admin NULL-`sod_class` escape found in cloud review). Test: `tests/V024__sod_exclusion_perm_span.pg`.
- **CA / offline per-migration entries (note):** the CA-program entries immediately below were authored at their PRE-RENUMBER numbers (V025/V030/V033/V034); the LIVE renumbered files are **V045 `ca_foundation`**, **V050 `conditional_access_core`**, **V053 `device_lockdown`**, **V054 `ca_device_bound_allowlist`** (+ V045–V066 for the rest of the CA/offline chain, **V067 `audit_canon` array fix**). Treat the prose as the design record; the actual file numbers in `dbschema/` are authoritative. The `access.policy_write` seed brings `AllPermissions` to **29** post-merge (branch's 28 + main's `scope_sets.manage`).
- **V042 (pre-renumber V025) — `ca_foundation`** (CA-F substrate). Creates: `user_group_members (id, user_id, group_id, source, created_at)` + RLS ENABLE+FORCE + `ugm_self` policy (read own rows); `user_devices.device_id bigint FK→devices.id` (nullable, SET NULL on delete — legacy pre-enrollment rows stay valid); `oauth_tokens.family_id uuid` (refresh-family; nullable; inert until CA-3). Seeds: `admin_permissions` rows for `access.policy_read` (non-sensitive) and `access.policy_write` (sensitive; `AllPermissions` count ⇒ 28). `system_config` row `ca_fail_mode = '"closed"'::jsonb` (default posture for `PolicyEngine.failMode`). Installs: `ca_validate_policy_document(p_conditions jsonb, p_grants jsonb) RETURNS boolean` — the SQL allow-list CHECK mirror of `shared/threat/policyschema.go`; rejects unknown keys, wrong-typed values, out-of-domain enums; returns TRUE on valid, raises on invalid. Guarded by `scripts/guards/check-migration-allocation.sh` (confirms V025 is true next-free + BZ079 unused before allocation). Test: `tests/V025__ca_foundation.pg`.
- **V047 (pre-renumber V030) — `conditional_access_core`** (CA-1 B1 core schema). Creates: `named_locations` (IP-range/country-set objects for `location_in` condition; soft-delete; `deleted_at`; name unique-where-active); `auth_strengths` (named authenticator-combination requirements; `phishing-resistant`/`passwordless`/`mfa` builtin seeds; `min_acr ∈ {aal1,aal2,aal3}`); `ca_templates` (3 starter policy templates: block-legacy-auth, mfa-for-admins, block-by-geo). Alters `conditional_access_policies`: adds `created_from_template text NOT NULL DEFAULT ''` + `deleted_at timestamptz`; widens `scope_type` CHECK to include `'role'`; rebuilds `ca_policies_priority_unique_idx` with predicate `WHERE state='on' AND deleted_at IS NULL` (replaces old `WHERE enabled` — uses the authoritative column). Converts the 5 baseline seeds from bare `{"action":"X"}` to grant-array shape `{"operator":"all","grants":[{"action":"X",…}],"reason":"…"}`. Extends `ca_validate_policy_document` (CREATE OR REPLACE) to accept `named_location` (int) and `auth_strength` (int) condition keys — LOCKSTEP with `shared/threat/policyschema.go allowedConditions`. Test: `tests/V030_schema.pg` (9/9).
- **V050 (pre-renumber V033) — `device_lockdown`** (CA-2 device lockdown / 终端安全). Extends `devices`: adds `enroll_state text NOT NULL DEFAULT 'unenrolled' CHECK IN ('unenrolled','enrolled','approved','revoked')`, `enrolled_by bigint REFERENCES users(id)`, `approved_by bigint REFERENCES users(id)`, `approved_at timestamptz`, `credential_kind text NOT NULL DEFAULT 'hmac' CHECK IN ('hmac')`. Creates: `device_enroll_events (id, device_id FK, actor_user_id, from_state, to_state, reason, created_at)` — enrollment lifecycle audit trail with RLS (user reads own device's events only; admin via worker/BYPASSRLS pool). Alters `user_imap_settings`: adds `imap_enabled boolean NOT NULL DEFAULT true` — per-user IMAP kill switch. Seeds: `feature.device_lockdown = FALSE` toggle (fail-closed — the toggle registry defaults it false at the gate). Seeds `ca_templates` row `'device-lockdown'` ("Device lockdown (native shells only)" — conditions `{"client_type":"legacy"}`, actions `{"require_compliant_device":true,…}`; born report_only via `ca_template_instantiate`). Test: `tests/device_lockdown_schema.pg`.
- **V051 (pre-renumber V034) — `ca_device_bound_allowlist`** (CA-2 Task 4 lockstep). Extends `ca_validate_policy_document` (CREATE OR REPLACE) to accept condition keys `device_bound (bool)` and `require_approved_client_app (bool)`, and the top-level action key `require_compliant_device (boolean)` (special-cases the validator: checks it is a JSON boolean; `dispatchAction` evaluates it before grants). LOCKSTEP: both the SQL allow-list and `shared/threat/policyschema.go allowedConditions` updated simultaneously.
- **`reducers/device_enroll_transition.sql`** (CA-2 Task 2 — BZ095). Single reducer for the enrollment lifecycle state machine: `unenrolled → enrolled → approved` (admin approve), `{enrolled,approved} → revoked` (admin revoke). Stamps `enrolled_by`/`approved_by`/`approved_at`/`revoked_at` on the `devices` row and writes an audit row to `device_enroll_events`. BZ095: unknown device OR illegal transition (e.g. `approved → enrolled`). Notifies `conditional_access` channel in-txn (via `ca_notify_policy_change`). Test: `tests/device_enroll_transition.pg`.
- **V025–V032** — S/MIME program forward migrations (recipient cert store, journal cert, processed-raw-ref, send/deliver encrypted flag, encrypted-no-FTS, recipient cert label, drop-inert-encrypt, verify-default-on). See `retired-docs:superpowers/specs/` S/MIME entries.
- **V033 — `journal_retry`** — journal queue retry/backoff plumbing (queue-failure-visibility wave).
- **V034 — `access_reviews`** (Access Reviews / recertification). Creates two admin-data tables (same no-RLS posture as `admin_role_assignments` — admin-gated routes, not per-mailbox user data): **`access_review_campaigns`** (`id`, `name`, `status` ∈ `open`/`closed`, `domain_scope` FK nullable, `created_by`/`closed_by` user FKs, timestamps) and **`access_review_items`** (`id`, `campaign_id` FK cascade-delete, `assignment_id` FK SET NULL on delete, and a **point-in-time snapshot set with NO FKs by design** — `user_id`, `role_group_id`, `domain_override`, `granted_by`, `granted_at`, `is_sso`, `decision` ∈ `undecided`/`keep`/`revoke`, `decided_by`/`decided_at`, `applied_at` [set by close ONLY when the revoke DELETE matched], `note`). The no-FK design on the snapshot columns is intentional: the historical record must survive the referent's deletion. `access_review_items_campaign_idx` on `(campaign_id)`. Tests: `tests/access_review_schema.pg` (schema invariants), `tests/access_review_start.pg`, `tests/access_review_decide.pg`, `tests/access_review_decide_bulk.pg`, `tests/access_review_close.pg` (30 assertions total across 5 files — all green).
- **V035 — `admin_protection`** (Admin-protection guard — Task 3). Installs two **last-Super-Admin backstop triggers** on `admin_role_assignments` and `users`. Both use `pg_advisory_xact_lock(1)` to serialize concurrent mutations on the sole-SA invariant. **`protect_last_super_admin()`** (`trg_protect_last_super_admin` BEFORE DELETE on `admin_role_assignments`): raises **BZ064** `admin_protection_last_super_admin` when deleting a Super Admin (role_group_id=1) row would leave zero OTHER **enabled** Super Admins (counts `WHERE role_group_id=1 AND user_id <> OLD.user_id AND u.enabled`, so a disabled target's own row is excluded — never spuriously blocks removing a disabled SA). **`protect_last_super_admin_suspend()`** (`trg_protect_last_super_admin_suspend` BEFORE UPDATE OF enabled on `users`): raises BZ064 when suspending (NEW.enabled=false) a user who is the last usable Super Admin. Both triggers are `DROP TRIGGER IF EXISTS` + recreate (idempotent); the migration also inserts `schema_migrations(35)`. Tests: `tests/admin_protection_triggers.pg`.
- **V036 — `bulk_role_jobs`** (Bulk role assignment — P3). Creates `public.bulk_role_jobs` (`id` bigserial PK, `op` ∈ `assign/revoke`, `role_id`/`actor_id` bigint, `user_ids` bigint[], `expires_at` nullable, `status` ∈ `queued/running/done/error` DEFAULT `queued`, `total` int, `processed` int DEFAULT 0, `results` jsonb DEFAULT `[]`, `error` text, `created_at`/`updated_at` timestamptz). No RLS: admin-data (cross-tenant by design, same posture as `eap_apply_jobs`). Partial index `bulk_role_jobs_queued_idx ON (created_at) WHERE status='queued'` (cheap claim poll). Queue-failure contract compliant (see §"Queue failure contract"): `status` has a terminal-failed value (`error`), `processed`/`results` serve resumable-progress (not attempt-count/backoff — the contract's columns serve the same observability intent; the worker retries at the job level, not the row level). Inserts `schema_migrations(36)`. Tests: `tests/bulk_role_queue_read.pg` (normalized queue counts/rows), `tests/bulk_role_job_apply.pg` (per-user savepoint loop), `tests/admin_is_super.pg`. Extended by V040 — see below.
- **V037 — `audit_chain_v2`** (Audit-log hardening). Adds `admin_audit_log.checksum text` column. Installs three functions (all `CREATE OR REPLACE`, overriding the V001 baseline stubs): **`audit_canon(jsonb) → text`** (IMMUTABLE; stable key-order JSONB serializer so a DR dump/restore can't reorder keys and produce a spurious tamper verdict); **`audit_row_hash(id, occurred_at, user_id, ip, action, target_type, target_id, before, after, notes, prev) → text`** (IMMUTABLE; `sha256` hex over the concatenated fields including the previous row's checksum — the single row-hash formula shared by the trigger and the verify function, no formula drift possible); **`trg_admin_audit_checksum() → trigger`** (BEFORE INSERT; acquires `pg_advisory_xact_lock` then assigns `NEW.id = MAX(id)+1` UNDER the lock so id-order = chain-order = commit-order, then writes `NEW.checksum` via `audit_row_hash`). **`verify_audit_chain(p_from_id, p_to_id) → TABLE(row_id, valid, occurred_at, action)`** (STABLE; recomputes each row's hash chaining from the row just before `p_from_id` as seed — a range verify starting mid-chain does not false-positive; walks in `ORDER BY id`, chains forward on the STORED checksum so a tampered row marks itself AND all successors invalid). One-time **backfill**: disables the append-only trigger, rewrites all existing rows with v2 checksums in id order, re-enables the trigger. All three functions also load as reducers at build time (double-load is idempotent — `CREATE OR REPLACE`). Tests: `tests/audit_chain.pg` (tamper detection, ranged verify, backfill).
- **V038 — `audit_policy`** (Audit-log hardening — policy singleton). Creates `public.audit_policy` singleton table (`id smallint PK DEFAULT 1 CHECK(id=1)`, `level text NOT NULL DEFAULT 'lean' CHECK(level IN ('lean','full'))`, `reason_required_areas text[] NOT NULL DEFAULT '{}'`, `updated_at timestamptz`, `updated_by bigint`). Seeds the initial row (id=1). No RLS: admin-data. The `audit_write` reducer reads this table as a level gate: `level='lean'` suppresses `tier='routine'` rows; `level='full'` writes all tiers. Tests: `tests/audit_policy.pg` (lean suppresses routine, full passes both).
- **V039 — `admin_ou_scope`** (RBAC OU scope — Task 1). Adds two **nullable** columns to `admin_role_assignments`: `scope_type text CHECK(IN ('ou','group','user'))` and `scope_id bigint`, with a paired NULL-consistency constraint (`(scope_type IS NULL) = (scope_id IS NULL)`) and a partial index `admin_role_assignments_scope_idx ON (scope_type, scope_id) WHERE scope_type IS NOT NULL`. Existing rows get `scope_type=NULL` (no OU narrowing) — behavior unchanged. Also installs the **`trg_dept_delete_nulls_scope()`** trigger function + `dept_delete_nulls_scope` BEFORE DELETE trigger on `departments`: nulls out `scope_type`/`scope_id` on any `admin_role_assignments` row whose `scope_type='ou'` and `scope_id=OLD.id` when a department is deleted (referential integrity without a hard FK). **V041 later replaces the CHECK constraint** to `IN ('ou','set')` (group/user scope retired at the grant level) **and replaces this trigger** with `trg_dept_delete_drops_grant` (DROP the grant row, never null-to-unrestricted). Tests: `tests/admin_ou_scope_schema.pg`.
- **V040 — `bulk_role_jobs_scope`** (Bulk OU scope — V040). Adds two **nullable** columns to `bulk_role_jobs`: `scope_type text CHECK(IN ('ou','group','user'))` and `scope_id bigint`, with paired NULL-consistency constraint. These carry a **uniform OU scope** applied to every target in the job: an assign job may carry one `scope_type='ou'` + `scope_id`; `NULL/NULL` = domain-wide on the OU axis (pre-V040 behavior). Mirrors the V039 shape on `admin_role_assignments`. The reducer (`bulk_role_job_apply`) reads these columns: passes them to `admin_scope_within` for the job-level Rule A scope-containment check (replaces the previous `NULL,NULL` which passed trivially), and stamps them onto every per-target `admin_role_assignments` INSERT/UPSERT. **V041 later updates the CHECK** to `IN ('ou','set')`.
- **V042 — `jit_activation`** (JIT admin role activation). Adds `eligible boolean NOT NULL DEFAULT false` and `activated_until timestamptz` to `admin_role_assignments`. Creates `public.admin_role_activation_policy` (per-role override: `role_group_id` PK → `admin_role_groups`, `max_duration_minutes int`, `require_justification bool`). Seeds two `system_config` keys (`jit.default_max_minutes`→480, `jit.default_require_justification`→false). Inserts the `rbac.jit` feature toggle (`enabled=false` — explicitly OFF; the toggle table's default is TRUE, so the INSERT is required to keep it off on a fresh load). `admin_assignment_active`, `admin_role_activate`, `admin_role_deactivate` reducers load on top.
- **V043 — `bulk_role_jobs_eligible`**. Adds `eligible boolean NOT NULL DEFAULT false` to `bulk_role_jobs` so a bulk-assign job can mark every resulting assignment as dormant-eligible (JIT-only). The worker passes this through to each `admin_role_assignments` INSERT/UPSERT.
- **V044 — `access_review_eligible`**. Adds `eligible boolean NOT NULL DEFAULT false` and `activated_until timestamptz` to `access_review_items`. The `access_review_start` reducer now snapshots these columns from `admin_role_assignments` so reviewers recertify standing eligibility — a dormant-eligible Super Admin appears in a campaign with their full JIT state visible.
- **V041 — `admin_scope_sets`** (Named governed scope containers — spec §3.2). Creates `public.admin_scope_sets` (`id` bigserial PK, `name` text NOT NULL, `domain_id` bigint FK→domains RESTRICT (NULL=global), `description` text, `created_by` bigint, `created_at`/`updated_at` timestamptz; UNIQUE NULLS NOT DISTINCT `(domain_id, name)`). Creates `public.admin_scope_set_members` (`set_id` FK→admin_scope_sets CASCADE, `member_type text CHECK IN ('ou','group','user')`, `member_id` bigint; PK `(set_id, member_type, member_id)`; secondary index on `(member_type, member_id)`). Adds **`usable_as_admin_scope boolean DEFAULT false NOT NULL`** to `public.distribution_groups` — opt-in eligibility flag (spec §3.3; a group is usable iff non-dynamic AND (`scim_external_id IS NOT NULL OR usable_as_admin_scope`)). Replaces the V039 `admin_role_assignments` CHECK with `IN ('ou','set')` and the V040 `bulk_role_jobs` CHECK with the same — group/user are retired at the grant level; they survive only as `member_type` values inside a scope-set. Installs three **drop-member triggers** (BEFORE DELETE on `departments`/`distribution_groups`/`users`): cascade-delete the matching `admin_scope_set_members` row + audit it (actor=NULL system event, no BZ). Installs **`trg_scope_set_restrict_inuse`** BEFORE DELETE on `admin_scope_sets`: RESTRICT if any live grant uses `scope_type='set' AND scope_id=OLD.id` (P0001). Replaces V039's `dept_delete_nulls_scope` trigger with **`trg_dept_delete_drops_grant`** — DELETE the `admin_role_assignments` row (never null-to-unrestricted = privilege-broadening). **Group-policy invariant:** only `is_dynamic=false` groups that are SCIM-synced OR flagged `usable_as_admin_scope` may be scope members; dynamic groups are permanently banned. Tests: `tests/admin_scope_within.pg`, `tests/admin_scope_set_guards.pg`.
- **`audit_write` reducer** (`reducers/audit_write.sql`): the ONLY path that inserts into `admin_audit_log` — both Go (via `internal/audit`) and all PL/pgSQL reducers call it. Takes `(p_actor, p_action, p_target_type, p_target_id, p_before, p_after, p_ip, p_notes, p_tier)`. Level gate: `p_tier='core'` always inserts; `p_tier='routine'` reads `audit_policy.level` and returns early at `'lean'`. The v2 trigger (`trg_admin_audit_checksum`) chains the new row. `BZ067` on an unknown tier. Tests: `tests/audit_write.pg` (tier gate, BZ067).

### Schema load recipe (test environment)

```bash
# Full rebuild of mailserver_test from scratch:
bash scripts/load-test-schema.sh

# Then run the pgTAP suite:
pg_prove -d mailserver_test sql/tests/*.pg
```

`scripts/load-test-schema.sh` first provisions the roles referenced by the migrations. It loads the baseline, applies the forward migrations, checks the installer grants before replay, runs one fixed-point reload of all `sql/reducers/*.sql`, then loads `tests/_fixtures.sql`. A final role pass grants access to the loaded objects. Before recreating a database the loader checks the version sequence, regular files, the canonical reducer dependencies and a nonempty reducer directory.

[Role provisioning](../scripts/provision-roles.sql) separates cluster-wide role creation from database grants. Keep runtime connections on the constrained `setjoin_app` role, worker tasks on a separate `setjoin_worker` pool, and migrations on the owner connection. Never use `SET ROLE` on a shared pool. [Role checks](tests/rls_role_model.pg) cover grants, role attributes and partition ownership. [Partition tests](tests/rls_partition_via_parent.pg) exercise the parent policy.

V001 enables and forces the `messages` and `message_tags` parent policies. [Policy](tests/rls_policies.pg), [JMAP](tests/rls_jmap_reducers.pg), [SMTP](tests/rls_smtp_delivery.pg) and [delegated mailbox](tests/rls_shared_mailbox_use.pg) suites exercise the scoped roles and denied operations. The [full RLS matrix](../server/crates/pg/tests/rls_full_matrix.rs) checks the current ownership manifest against live PostgreSQL.

### Key files

| Path | What it owns |
|---|---|
| [V001](dbschema/V001__baseline.sql) | Unified schema, policies, FORCE RLS, triggers, current-month partition initialization, default data, grants, lineage and initial ledger entry. Canonical routines stay in `reducers/`. |
| `tests/rls_policies.pg` | pgTAP: 15 assertions — proves the V003 policies correct by ENABLE+FORCE on the REAL `messages`/`message_tags` inside `BEGIN…ROLLBACK`, `SET LOCAL ROLE setjoin_app`: read isolation GUC=A/B (messages + message_tags via EXISTS), empty-GUC fail-closed, WITH CHECK write-path (own INSERT lives; foreign-mailbox INSERT + foreign-message tag raise 42501), perf-shape (InitPlan present — GUC evaluated once; no-seq-scan/covering-index use is a bench question, not asserted). Divergent ids via `mk_account`. (Self-contained: its own ENABLE/FORCE in a rolled-back tx — independent of V004's persistent FORCE.) |
| `tests/rls_jmap_reducers.pg` | pgTAP: 9 assertions (W6) — drives the REAL `jmap_email_get`/`jmap_email_query` reducers as `SET LOCAL ROLE setjoin_app` under V004's FORCE. Makes RLS **load-bearing** (not redundant with the reducers' own `m.mailbox_id = p_mailbox_id` filter) by DESYNCing the arg from the GUC: call p=A while GUC=B → 0 rows (RLS overrides the app filter — the fail-open class). Matching GUC returns the rows; non-vacuous via a superuser control. |
| `tests/rls_smtp_delivery.pg` | pgTAP: 6 assertions (W6) — the BYPASSRLS worker role is **load-bearing for delivery**. As `setjoin_worker` a cross-tenant delivery INSERT into B's mailbox succeeds with NO GUC (delivery is cross-tenant — correct); as `setjoin_app` WITHOUT/with-wrong (sender) GUC the same write fails-closed (WITH CHECK → 42501); with the recipient's own GUC it succeeds (the deny is the GUC discriminating). |
| `reducers/README.md` | Full reducer contract index (function signatures, params, notify channels, state bumps) |
| `reducers/app_notify.sql` | **Single choke point for every `pg_notify` in the reducer layer** (`app_notify(p_channel, p_payload)`). Always emits the real `pg_notify` (behavior identical); ADDITIONALLY tees the payload into the test-only `_test_notify_log` when the session GUC `app.capture_notify='on'` so a pgTAP test (whose `BEGIN…ROLLBACK` can't observe a real LISTEN) can assert a push fired/channel/payload. **Prod-safe by two independent guards:** GUC defaults OFF (NULL → `pg_notify`-only) AND `_test_notify_log` lives only in `tests/_fixtures.sql` (never in a migration → absent in prod). Loaded early (no deps). Guarded by `scripts/guards/check-app-notify.sh` (fails CI on any raw `pg_notify(` outside this file). |
| `reducers/notify_state_change.sql` | Single owner of JMAP state-bump + push (`notify_state_change(p_mailbox_id, p_tag_id)`); migrated callers route their bump+push through it. Its push goes through `app_notify` (`-- deps: bump_email_state, bump_tag_mailbox_state, app_notify`) — see "Single-owner state-bump + push" below |
| `tests/notify_state_change.pg` | pgTAP: 7 assertions (email always bumped; tag conditional on non-NULL p_tag_id; no per-tag double-bump; BZ034 on NULL mailbox). The downstream `send.pg`/`deliver.pg`/`transition_message_location.pg`/`jmap_email.pg` now ALSO assert the real `tag:{mailbox}` push via the `app_notify` capture (`SET LOCAL app.capture_notify='on'` → `notify_count`/`last_notify_event`), proving the push fired/channel/once/state_change — not just that the token bumped. |
| `reducers/notify_calendar_state.sql` | **Calendar secondary seam** (`notify_calendar_state(p_owner_mailbox_id, p_event_id, p_calendar_id, p_event)`): bumps `calendars.jmap_state` for the event's calendar (scoped to the owner mailbox) + `pg_notify('calendar:{owner}', {event,event_id,calendar_id})`. **`p_owner_mailbox_id` is the calendar-OWNER mailbox** — `p_mailbox_id` on the JMAP path, `v_event.cal_mailbox_id`/`v_master.cal_mailbox_id` on the iMIP path (where `p_mailbox_id` is NULL). Returns new state; BZ034 if owner NULL. Callers: `jmap_calendar` (create/destroy/update), `calendar_itip` (`event_send_update`), `calendar_recurrence`. `-- deps:` none (base tables). |
| `tests/notify_calendar_state.pg` | pgTAP: 9 assertions (returns new state = old+1; bump-once; push-fires; owner-scope — foreign owner bumps nothing; BZ034 on NULL owner + no bump on that path; **+ real `calendar:{owner}` push captured via `app_notify` — fired once, verbatim event name in payload**). |
| `reducers/notify_contact_state.sql` | **Contact secondary seam** (`notify_contact_state(p_mailbox_id, p_event, p_contact_id)`): bumps `addressbooks.jmap_state` for EVERY book of the mailbox (the contacts/groups domain token — readers take `MAX`, so MAX advances by one) + `pg_notify('contact:{mailbox_id}', {event,contact_id})`. Folds in the former `bump_contact_group_state` (now a thin wrapper). Does NOT touch the per-group `contact_groups.jmap_state` (a different, group-scoped token — Decision B). Returns new MAX; BZ034 if mailbox NULL. Callers: `jmap_contact` (create/update/destroy), `bump_contact_group_state`. `-- deps:` none (base tables). |
| `tests/notify_contact_state.pg` | pgTAP: 10 assertions (returns new MAX = old+1; all owner books bumped; foreign mailbox untouched; group-domain `contact_id=NULL` path; `bump_contact_group_state` delegates + bumps; BZ034 on NULL mailbox; **+ real `contact:{mailbox}` push captured via `app_notify` — fired once, verbatim event name**). |
| `reducers/notify_task_state.sql` | **Task secondary seam — PUSH-ONLY** (`notify_task_state(p_mailbox_id, p_event, p_task_id)`): reads (does NOT bump) `MAX(tasks.jmap_state)` for the mailbox + `app_notify('task:{mailbox_id}', {event,task_id})`. The per-row `tasks.jmap_state` bump stays in `jmap_task.sql` (the seam never re-bumps — avoids double-count). Returns current MAX; BZ034 if mailbox NULL. Callers: `jmap_task` (create/update/destroy). Allowlisted in Check E (alongside the other `notify_*_state` seams). `-- deps:` none (base tables). |
| `tests/notify_task_state.pg` | pgTAP: 8 assertions (returns current MAX, push-only — does NOT bump; foreign mailbox untouched; empty mailbox returns 0; BZ034 on NULL mailbox; **+ real `task:{mailbox}` push captured via `app_notify` — fired once, verbatim event name**). `jmap_task.pg` (5→8) asserts create/update/destroy each fire the push. |
| `reducers/transition_message_location.sql` | **The single, atomic owner of EVERY `location` exclusive-group move** (`transition_message_location`) + the draft-delete pattern (`delete_draft_message`); both push via `notify_state_change`. The lower-level `set_message_location` (utils_tags.sql) is now an INTERNAL primitive that `transition_message_location` delegates the swap to — no reducer calls `set_message_location` directly anymore. Two params make the seam load-bearing at every call site without behavior change: `p_added_by` (DEFAULT `'user'`) threads message_tags provenance; `p_notify` (DEFAULT TRUE) is passed FALSE by callers that already emit one push for the whole op (batch loops, send(), recall). Adopted at: `jmap_email` destroy/recover, `rule_engine` move_to/delete (consolidated set+notify into one seam call), `send` DLP quarantine, `recall`. `-- deps: set_message_location, get_tag_id, notify_state_change` |
| `tests/transition_message_location.pg` | pgTAP: 23 assertions (swap keeps exactly one location tag; old tag removed; state bumped once; counters via triggers; idempotent same-target; BZ019 on unknown/foreign tag; BZ035 reserved for >1 location; draft delete removes row+tags; foreign-mailbox no-op R3; **p_added_by provenance stored; 4-arg defaults to 'user'; p_notify=FALSE suppresses the state bump but still performs the swap; + real `app_notify` capture — default p_notify=TRUE pushes once with state_change, p_notify=FALSE emits NO push**) |
| `reducers/quarantine_message.sql` | **The single, atomic owner of the cross-group quarantine transition** (`quarantine_message`): remove the message's real `location`-group tag(s) + add the `Quarantined` (`quarantine`-group) tag + write ONE `quarantined_messages` audit row, in one txn. Replaces the five non-atomic pool statements in `smtp/inbound.go processQuarantine`. NOT `transition_message_location` (that swaps WITHIN `location`); quarantine crosses exclusive-groups. R3-scoped (resolves the tag + message IN `p_mailbox_id` → foreign mailbox no-ops with **BZ074**); records the REAL `original_tag` (not the Go's hard-coded `'Inbox'`); `p_notify` (DEFAULT TRUE — the named fix) pushes via `notify_state_change(mailbox_id, quarantine_tag_id)`. `-- deps: get_tag_id, tag_message, notify_state_change` |
| `tests/quarantine_message.pg` | pgTAP: 12 assertions (leaves exactly one quarantine-group tag + NO location tag; exactly one audit row with virus_name/reason_type; original_tag records the REAL current location — a rule-moved-to-Spam message records `'Spam'`; foreign-mailbox + unknown-message both BZ074 no-ops with no stray audit row; default p_notify=TRUE pushes on `tag:{mailbox}` once with `state_change`). Mutation-proof: dropping the audit insert reds tests 4-7; dropping the tag swap reds tests 2-3. Divergent ids via `mk_account`. |
| `reducers/resolve_identity.sql` | **The single address → person resolver seam (ADR-004 §3)** — the reducer-layer **co-evolving twin** of `authserver`'s `connector.ResolveIdentitySQL`. `resolve_identity(p_address) → TABLE(user_id, primary_mailbox, domain_id)`; resolves a person by ANY of their addresses (`users.email` ∪ `aliases.email` ∪ `users.ad_upn`, case-insensitive, enabled users only); zero rows for unknown/disabled. STABLE. **The matching WHERE predicate MUST stay structurally identical to the Go twin** — the two share the rule (predicate) but differ in projection (this reducer returns 3 columns; the Go fragment returns the full Identity row). Drift = split-brain identity (auth logs you in, mail can't find your mailbox). Enforced statically by `scripts/guards/check-identity-predicate.sh` (definition guard: extracts + normalizes away the cosmetic `$1`/`p_address`, `m`/`mb` alias, whitespace, and the reducer-only `IS NOT NULL` null-guard, then diffs both WHERE clauses; selftest `check-identity-predicate-selftest.sh`; wired into `scripts/test.sh`; shared/identity plan 2026-06-18). Calendar owner/delegate/attendee/grantee lookups call this instead of `users.email` only (which missed alias/UPN-addressed people): `calendar_sharing` (shared-read owner + share grant/revoke target), `jmap_calendar` (delegatedFrom + organizer_name), `calendar_itip` (iMIP REPLY attendee). `-- deps:` none (base tables). |
| `tests/resolve_identity.pg` | pgTAP: 10 assertions (resolve by primary / sister-domain alias / UPN; case-insensitive; `primary_mailbox` is the is_primary mailbox, divergent from user_id; home domain via alias; unknown→0 rows; disabled→0 rows; NULL safe). |
| `reducers/cjk_to_ascii.sql` | **PG-native CJK→ASCII transliterator** (`cjk_to_ascii(p_in TEXT) → TEXT`). STABLE, STRICT (NULL→NULL). Surname-aware longest-match (2-char then 1-char lookup in `cjk_surname`); falls back to per-codepoint `cjk_pinyin` table; Latin/punct passes through unchanged. Called by `email_address_policy_render_one` to expand `{given_name}`/`{surname}`/`{first_initial}`/`{department}` template vars from CJK display names. No deps (reads `cjk_surname`/`cjk_pinyin` base tables). |
| `reducers/email_address_policy_render_one.sql` | **Single-address template renderer** (`email_address_policy_render_one(template, first, last, username, dept, n) → TEXT`). Expands `{given_name}`/`{surname}`/`{first_initial}`/`{username}`/`{department}`/`{n}` via `cjk_to_ascii`; lowercases; returns the rendered local-part prefix (before `@`). `-- deps: cjk_to_ascii`. |
| `reducers/email_address_policy_render.sql` | **Policy→address renderer** (`email_address_policy_render(p_policy_id, p_user_id, p_mailbox_id) → JSONB`). Resolves the user's first/last/username/dept/domain, calls `email_address_policy_render_one` for the primary template + each additional template (with numeric suffix on conflict), returns `{primary, additionals[]}`. `-- deps: email_address_policy_render_one`. |
| `reducers/email_address_policy_apply.sql` | **Per-mailbox EAP application** (`email_address_policy_apply(p_mailbox_id, p_user_id) → TEXT`). Finds the first matching enabled policy by priority, renders the address, updates `mailboxes.email` + `users.email` when changed (preserves old primary as alias via `aliases`; raises **BZ077** `eap_alias_conflict` if old address is already owned elsewhere; rejects a non-local rendered domain with **BZ078** `eap_nonlocal_domain`; additional-template aliases are best-effort, colliding ones coalesced), sets `field_policy.email = 'local_only'` (durable override so AD sync cannot overwrite), bumps `mailbox_set_state`. No-op when `users.address_policy_enabled = FALSE` or no policy matches. `-- deps: email_address_policy_render, bump_mailbox_set_state`. Called by `provision_account` at account-create time (gated on `feature.email_address_policy`). |
| `reducers/email_address_policy_apply_bulk.sql` | **Bulk re-application** (`email_address_policy_apply_bulk(p_policy_id BIGINT DEFAULT NULL) → INT`). Gated on `feature.email_address_policy`; sweeps every policy-enabled primary mailbox (`ORDER BY m.id` for deterministic numeric suffixes), calls `email_address_policy_apply` per recipient, returns the count CHANGED. The `eapjobs` Go worker (not this reducer) owns the `eap_apply_jobs` row lifecycle (claim → up-front `total` → terminal `applied`/`status`). `-- deps: email_address_policy_apply`. |
| `reducers/email_address_policy_match_count.sql` | **Condition match counter** (`email_address_policy_match_count(p_dept TEXT[], p_domain_ids BIGINT[], p_mtype TEXT[], p_ad_ou TEXT[]) → INT`). Counts policy-enabled primary mailboxes matching the four ANDed conditions (NULL = any) without changing anything. Powers the admin live "matches N recipients" badge and the worker's up-front job `total`. No deps beyond base tables. |
| `reducers/provision_account.sql` (EAP hook) | `provision_account` calls `email_address_policy_apply` at account-create time when `feature.email_address_policy` is enabled (line ~192). `-- deps: email_address_policy_apply` added to the reducer's header. This is the governance-wiring that makes EAP fire on every new account without touching the Go gateway provisioning path. |
| `reducers/build_jmap_get_response.sql` | **The single JMAP get-envelope seam (RFC 8621 §5.1)** — `build_jmap_get_response(p_mailbox_id, p_state, p_list, p_found_ids, p_requested) → {accountId, state, list, notFound}` (STABLE, `-- deps:` none, pure JSONB off its args). `notFound` is a **found-set diff** — `p_requested` minus `p_found_ids` (the ids the caller emitted into `p_list`), computed in p_requested order via `array_agg(x) FROM unnest(p_requested) x WHERE x <> ALL(p_found_ids)` (NOT a set EXCEPT — that reorders); `p_requested IS NULL ⇒ notFound JSON null` (the all-objects "/get"). Because the diff runs against the caller's **already-owner-scoped** found-set, the seam has **no table knowledge and cannot mis-scope** — the prior copy-paste drift (4 of 9 get reducers probed `WHERE id=x` org-wide, a cross-mailbox existence oracle — see the notFound-oracle fix note below) is now un-expressible. **Adopted by all 9 get blocks:** `jmap_email_get`, `jmap_thread_get` (TEXT thread-id variant — passes its emitted thread-id list as `p_found_ids`), `jmap_contact_get`, `jmap_calendar_event_get`, `jmap_contact_group_get` (5 BYTE-IDENTICAL), `jmap_task_get`, `jmap_addressbook_get`, `jmap_calendar_get`, `jmap_mailbox_get` (4 notFound-scope FIXED). Each keeps its `FOR`-LOOP projection verbatim, also collects `v_row.id::TEXT` into a `v_found TEXT[]`, and replaces its inline `RETURN jsonb_build_object(envelope…)` with the seam call. Go gateway untouched. Callers declare `-- deps: build_jmap_get_response`. Wired into `migrations/V001`'s reducer `\i` block (early) for load-cleanliness; `reload-reducers.sh`'s glob + double pass load it regardless. |
| `tests/build_jmap_get_response.pg` | pgTAP: 11 assertions — envelope shape (accountId/state/list pass-through); `p_requested NULL ⇒ notFound present + JSON null`; requested-but-not-found ⇒ in notFound; requested-and-found ⇒ absent (empty misses ⇒ JSON null, no `[]` case, matching the pre-seam `array_agg`-over-no-rows); REQUEST-ORDER preservation (incl. duplicates, NOT sorted/EXCEPT order); interleaved found/missing removed in place; empty-list edge; TEXT thread-id shape. |
| **notFound-oracle fix (WAVE 5)** | `jmap_task_get`/`jmap_addressbook_get`/`jmap_calendar_get`/`jmap_mailbox_get` previously computed `notFound` with an ORG-WIDE existence probe (`WHERE id=x`, no `mailbox_id`): a client requesting another mailbox's task/addressbook/calendar/tag id got it back as **silently-absent-from-`notFound`** (the row exists somewhere) instead of **present-in-`notFound`** (you don't own it) — a cross-mailbox existence oracle and a `list`/`notFound` contract violation. Their main `FOR`-LOOPs were already mailbox-scoped (the row never leaked into `list`), so routing through the found-set-diff seam makes `notFound` owner-correct for free. The one non-behavior-preserving change in WAVE 5; the 5 scoped families stay byte-identical. Pinned by per-reducer DIVERGENT-id (`mk_account`) tests in `jmap_task.pg`/`jmap_mailbox.pg`/`jmap_contact.pg` (addressbook)/`jmap_calendar.pg` (calendar): request `[own_id, foreign_id]` ⇒ `foreign_id ∈ notFound`, `own_id ∉ notFound`. |
| `schema/019_tags.sql` | Tags table + `create_system_tags()` + mailbox-insert trigger (auto-creates 10 system tags per mailbox) |
| `schema/030_message_tags.sql` | `message_tags` partitioned junction table + exclusive-group enforcement trigger + counter maintenance trigger |
| `schema/031_snooze.sql` | Snooze/schedule timer columns on `message_tags` |
| `schema/038_feature_toggles.sql` | `feature_toggles` table + NOTIFY trigger + seed data |
| `schema/014_system.sql` | `system_config` key-value store, `crash_events` (append-only), `health_history`, `health_alerts` |
| `reducers/admin_assignment_active.sql` | `admin_assignment_active(p_eligible boolean, p_activated_until timestamptz) → boolean` — **STABLE INLINE function; the single JIT gate**. Returns TRUE iff the assignment is currently granting permissions: `NOT rbac.jit` (toggle off → all rows active, behaviorally inert) OR `eligible=false` (standing assignment → always active) OR `activated_until IS NOT NULL AND activated_until > now()` (active window open). Reads the toggle INTERNALLY so the gate can never be forgotten at a call site (D7). Called by `admin_effective_authority`, `admin_can_reach`, `admin_is_super`. `-- deps:` none (reads `feature_toggles`). Test: `tests/jit_guards.pg`. |
| `reducers/admin_role_activate.sql` | `admin_role_activate(p_actor bigint, p_role_group_id bigint, p_duration_minutes int, p_justification text) → timestamptz` — **VOLATILE self-service activation**. Requires `rbac.jit` ON and an `eligible=true` assignment for `(p_actor, p_role_group_id)`; else **BZ104** (`jit_not_enabled_or_not_eligible`). Enforces `require_justification` from the role's policy (or global default); empty/NULL justification when required → **BZ105** (`jit_justification_required`). Clamps `activated_until` to `MIN(now()+duration, expires_at)`. Writes a `jit_activate` audit row (tier=core). Lazy expiry — no worker needed; `admin_assignment_active` compares `activated_until > now()` per-request. Returns the `activated_until` timestamp. `-- deps:` `admin_assignment_active`. Test: `tests/admin_role_activate.pg`, `tests/jit_guards.pg`. |
| `reducers/admin_role_deactivate.sql` | `admin_role_deactivate(p_actor bigint, p_role_group_id bigint) → void` — **VOLATILE self-service deactivation**. NULLs `activated_until` on the actor's own `eligible=true` assignment. Writes a `jit_deactivate` audit row (tier=core). No-op if no eligible assignment exists (never errors). `-- deps:` none. Test: `tests/admin_role_deactivate.pg`, `tests/jit_guards.pg`. |
| `reducers/admin_effective_authority.sql` | `admin_effective_authority(p_user_id BIGINT, p_active_only BOOLEAN DEFAULT TRUE) → TABLE(perms TEXT[], scope BIGINT, ou_reach TEXT[], is_unconfined BOOLEAN)` — **STABLE helper** (genuinely read-only; no locks). Resolves a user's effective admin authority: `perms` = DISTINCT union of all active role-group permission arrays; `scope` = **broadest reach** (NULL/global when ANY active assignment is unscoped; otherwise the smallest domain id); `ou_reach` = array of `departments.path` values from all active OU-scoped assignments (NULL when the user has any unscoped assignment); **`is_unconfined`** = `EXISTS(active grant WHERE scope_type IS NULL)` — TRUE iff the actor holds any object-unrestricted grant (reaches the whole domain-limited object space). **`is_unconfined` is the load-bearing P0 fix: object-unconfined must NEVER be inferred from a NULL/empty `ou_reach`** — a `'set'`-confined actor has `ou_reach` NULL yet is confined; the old guards read NULL as "unconfined → whole domain" (privilege-escalation hole). Appended as the LAST column so named-column callers (`a.perms`/`a.scope`, the Go `fetchMembers`/manageable queries) are unaffected; `SELECT *`/RECORD callers gain it. **Intentionally opposite to Go `permissions.Resolve`** (narrowest-wins enforce vs broadest-wins guard). **ACTIVE-ONLY by default (JIT, V042):** with `p_active_only => TRUE` (default) the `active` CTE is gated by `admin_assignment_active(ra.eligible, ra.activated_until)`, so a dormant-eligible assignment grants NOTHING = "what the user CURRENTLY wields" — correct for every actor-authority caller. For TARGET protection (eligible-OR-active = "what the user COULD wield") pass **`p_active_only => FALSE`**, which drops the JIT gate so a dormant-eligible higher admin still counts (the dormant-window-abuse guard); only `admin_protection_check` uses the FALSE form. (This `p_active_only` flag replaced the former verbatim-duplicate `admin_effective_authority_potential` reducer.) STABLE. `-- deps:` `admin_assignment_active` (else base tables). Test: `tests/admin_effective_authority.pg`, `tests/jit_guards.pg`. |
| `reducers/admin_set_reaches.sql` | `admin_set_reaches(p_set_id bigint, p_target bigint) → boolean` — **STABLE** hot-path reach probe for a single scope-set + target. TRUE iff any member of the set covers the target: `ou` member → target's department is in the OU subtree; `group` member → target's PRIMARY mailbox is a static member of the group (via `admin_mailbox_in_group`); `user` member → target IS the member. An empty set or all-∅ members → FALSE (fail-closed). **Consistency invariant:** `admin_set_reaches(S,u) ⇔ u ∈ admin_scope_member_users('set',S)` (asserted in `tests/admin_scope_set_guards.pg`). `-- deps:` `admin_mailbox_in_group`, base tables (`admin_scope_set_members`, `users`, `departments`, `mailboxes`). |
| `reducers/admin_mailbox_in_group.sql` | `admin_mailbox_in_group(p_group_id bigint, p_mailbox_id bigint) → boolean` — **STABLE** non-materializing membership test. TRUE iff `distribution_group_members` has a row for `(group_id, mailbox_id)`. STATIC ONLY — dynamic groups are banned from RBAC scope (spec §3.3), so no dynamic-filter evaluation. Indexed point lookup; FALSE for a missing group (fail-closed). Used by `admin_set_reaches` in the hot reach path. `-- deps:` base table `distribution_group_members`. |
| `reducers/admin_scope_member_users.sql` | `admin_scope_member_users(p_scope_type text, p_scope_id bigint) → SETOF bigint` — **STABLE** enumeration of the user ids a single grant scope covers. `'ou'` → users whose `departments.path` is in the subtree (`= sd.path OR LIKE sd.path||'/%'`). `'set'` → union over the set's members: `ou` member → subtree users; `group` member → users whose PRIMARY mailbox is a static member of the group (`distribution_group_members.mailbox_id → mailboxes WHERE is_primary → user_id`); `user` member → the user directly. **Consistency invariant (asserted in `tests/admin_scope_set_guards.pg`):** `u ∈ admin_scope_member_users('set',S) ⇔ admin_set_reaches(S,u)`. Cold path only (grant-time Rule A + the 5 sensitive ops); materialising is fine. `-- deps:` base tables (`users`, `departments`, `admin_scope_set_members`, `distribution_group_members`, `mailboxes`). |
| `reducers/admin_actor_reach_users.sql` | `admin_actor_reach_users(p_user bigint) → SETOF bigint` — **STABLE** union of `admin_scope_member_users` over the actor's active `'ou'`/`'set'` grants (the scope_type-NULL/unconfined case is handled by `is_unconfined` upstream, so this enumerates ONLY object-confined grants). Used by `admin_protection_check`'s per-user union containment (object-axis domination arm). `-- deps:` `admin_scope_member_users`, table `admin_role_assignments`. |
| `reducers/admin_can_reach.sql` | `admin_can_reach(p_actor bigint, p_target bigint) → boolean` — **STABLE per-target OU enforcement primitive**. TRUE iff the actor has at least one active admin role assignment whose domain AND OU both cover the target (union across assignments, intersection within one). Domain coverage: `COALESCE(domain_override, role_group.domain_scope) IS NULL` (all domains) OR the target's ownership domain matches — `users.domain_id` for members, but immutable `guest_accounts.host_domain_id` through the RLS-safe `guest_account_host_domain` helper for guests (`users.domain_id=guest.invalid` is routing-only). OU coverage is unchanged: `scope_type IS NULL` (no OU narrowing) OR the target's `departments.path` equals or is a descendant of the scoped department's path (`td.path = sd.path OR starts_with(td.path, sd.path||'/')`; the slash boundary means `/eng` covers `/eng/backend` but NOT `/engineering`). Thus a domain-only admin reaches its domain's department-less guest, while an OU-confined admin does not. Used by the Rule B enforcement sites in Go handlers (`AssignMember`/`RemoveMember`/`Update`/`Delete`/`ResetPassword`), guest-invite revoke, and the manageable-flag queries to gate per-target reach. **ACTOR ACTIVE-ONLY (JIT, V042):** the actor scan is gated by `admin_assignment_active(ra.eligible, ra.activated_until)` — a dormant-eligible actor reaches no one. `-- deps:` `guest_account_host_domain`, `admin_set_reaches`, `admin_assignment_active` (else base tables `admin_role_assignments`, `admin_role_groups`, `departments`, `users`). Test: `tests/admin_can_reach.pg`, `tests/jit_guards.pg`. |
| `reducers/admin_can_manage.sql` | `admin_can_manage` retains the route-layer compatibility rule that a zero-assignment actor is not scope-narrowed; it is never sufficient as the sole authorization gate. `admin_can_manage_with_permission(actor,target,permission)` is the strict security-mutation primitive: one persisted, unexpired, JIT-active assignment must carry the requested permission and cover the target's domain plus OU/set reach on that same row. Zero assignments deny, closing stale-JWT permission windows. `admin_reset_password` uses the strict form for `users.password_reset`. |
| `reducers/admin_is_super.sql` | `admin_is_super(p_user_id bigint) → boolean` — **STABLE shared predicate, "is CURRENTLY super" (JIT-gated)**: `EXISTS (SELECT 1 FROM admin_role_assignments WHERE user_id=p_user_id AND role_group_id=1 AND (expires_at IS NULL OR expires_at > now()) AND admin_assignment_active(eligible, activated_until))`. A **dormant-eligible** SA is NOT super while `rbac.jit` is ON (it must `admin_role_activate` first — closes the compound-actor seam where a dormant SA + an active lower role would dominate a peer SA with no time-box/audit); toggle OFF ⇒ `admin_assignment_active` TRUE ⇒ unchanged (a standing SA is `eligible=false` → active). Extracted from the inline `EXISTS` previously duplicated in `admin_protection_check.sql`; called by `admin_protection_check` (Super-Admin short-circuit) and `bulk_role_job_apply` (job-level Rule-A bypass) — both want the **active** "currently super" semantic. The TARGET-side last-usable-SA EXISTS in `admin_protection_check` deliberately does **not** use this helper (stays `expires_at`-only — a dormant-eligible SA still counts as a usable SA for lockout-prevention). `-- deps:` `admin_assignment_active`. Tests: `tests/admin_is_super.pg` (active vs expired role-1), `tests/jit_guards.pg` (d: compound-actor closed → BZ065; d2: activation restores). |
| `reducers/admin_protection_check.sql` | `admin_protection_check(p_actor_id, p_target_id, p_op, p_role_group_id) → VOID` — **VOLATILE guard** called by Go handlers **on their own transaction** before each of the 5 sensitive ops (`delete`/`suspend`/`password_reset`/`assign_role`/`remove_role`). Acquires the V172 authority advisory fence before its `SELECT … FOR UPDATE` principal lock, preserving the repository-wide advisory→row order, then: (1) **self-protection** — BZ066 when actor == target and op ∈ `delete`/`suspend`/`assign_role` (**with 等保三级 gate for `assign_role`:** self-assign is blocked ONLY when `dengbao.sod_mode` is ON AND the actor is NOT a Super Admin — `admin_is_super(actor_id)` short-circuits; `remove_role` self is always allowed); (2) **Super-Admin short-circuit** — calls `admin_is_super(actor_id)` (the extracted helper, now JIT-gated: a dormant-eligible SA does NOT short-circuit until activated) for the role_group_id=1 dominates-all test; (3) **domination check** — BZ065 when target perms ⊄ actor perms (subset-or-equal), or when target has global scope and actor is domain-scoped, **or when the object axis (OU + set) is outranked** — **per-user union containment**: gated on `cardinality(v_target.perms) > 0 AND NOT v_actor.is_unconfined`, block iff `v_target.is_unconfined` (target reaches the whole object space) OR the target reaches a user the actor cannot (`EXISTS(admin_actor_reach_users(target) tu WHERE NOT admin_can_reach(actor, tu))`). This **replaced the old `ou_reach`-array containment arm** (which read a `'set'`-confined target's NULL `ou_reach` as "broader" — the P0): object-unconfined is now read from `is_unconfined`, never inferred from a NULL/empty array, and a multi-grant actor's reach is the UNION across grants. BZ065 `admin_protection_outranked`; (4) **last-usable-SA pre-check** — BZ064 when the op would leave zero OTHER enabled Super Admins (counts excluding the target). VOLATILE because the `FOR UPDATE` lock is non-read-only. **JIT asymmetry (V042):** the **actor** authority comes from `admin_effective_authority(actor)` (ACTIVE-ONLY default — a dormant-eligible actor wields nothing), but the **target** comes from `admin_effective_authority(target, FALSE)` (eligible-OR-active — a dormant-eligible higher admin stays protected, the dormant-window-abuse guard). The last-usable-SA `v_target_is_sa` EXISTS + the role_group_id=1 count stay `expires_at`-only (a dormant-eligible SA is a usable SA → still blocks lockout). SoD (`sod_exclusion_guard`) already counts eligible rows so it bites on eligible with no code change. `-- deps:` `admin_effective_authority`, `admin_is_super`, `admin_can_reach`, `admin_actor_reach_users`. Tests: `tests/admin_protection_check.pg`, `tests/admin_scope_set_guards.pg`, `tests/jit_guards.pg`. |
| `reducers/admin_actor_contains_ou.sql` | `admin_actor_contains_ou(p_actor bigint, p_path text) → boolean` — **STABLE structural-OU-containment helper**. TRUE iff the OU at `p_path` sits at/under the actor's **STRUCTURAL OU reach** = the actor's own active `'ou'` grants ∪ the `'ou'` MEMBERS of the actor's active scope-sets (`p_path = d.path OR p_path LIKE d.path||'/%'`). **Subtree containment, never point-in-time membership** — a department's population grows via routine `users.department_id` writes (NOT a privileged set-edit), so this covers FUTURE members and is forever-safe. Group/user set members do NOT provide OU containment (they cover specific users, not a growing subtree). `p_path` NULL (unknown OU) → FALSE (fail closed). The object-OU arm of `admin_scope_within`. `-- deps:` base tables (`admin_role_assignments`, `admin_scope_set_members`, `departments`). Test: `tests/admin_scope_within.pg`, `tests/admin_scope_set_guards.pg`. |
| `reducers/admin_scope_within.sql` | `admin_scope_within(p_actor bigint, p_grant_scope_type text, p_grant_scope_id bigint, p_grant_domain bigint) → boolean` — **STABLE Rule-A scope-containment predicate**. TRUE iff a grant carrying `(domain, OU/set)` is at/under the actor's own reach — closes the self-broaden hole (Rule A was perms-only, so a scoped admin with `roles.assign` could write a root/NULL-scope grant and reach the whole org). **Object axis (spec §5 per-member structural rule):** `is_unconfined` actor → any grant TRUE (**never inferred from an empty `ou_reach` array — the P0**); otherwise an unrestricted (no-scope) grant from an object-confined actor is FALSE (broadening). An **OU grant** is decided by `admin_actor_contains_ou` — **subtree containment over the actor's own OU grants ∪ its scope-sets' OU members** (covers FUTURE department members; this **replaced the old per-user path** that resolved the OU to its CURRENT members and was **vacuously TRUE for an empty OU** → escalation when HR later moved a user in via a routine `users.department_id` write; it also fixes the old over-block where a mixed ou+set actor's OU grant ignored set coverage). A **set grant** requires every member within reach: `ou` members by the same structural containment, `user`/`group` members point-in-time via `admin_can_reach` (the spec's accepted user-move / SoD-bounded-group-drift residual). Unknown `scope_type` → FALSE (fail closed). **Domain axis:** a global actor (`scope` NULL) grants any domain; a domain-scoped actor only their own; a NULL grant domain from a domain-scoped actor is FALSE. Wired into `bulk_role_job_apply` (BZ068). `-- deps:` `admin_effective_authority`, `admin_can_reach`, `admin_actor_contains_ou`, table `departments`. Test: `tests/admin_scope_within.pg`, `tests/admin_scope_set_guards.pg`. |
| `reducers/bulk_role_job_apply.sql` | `bulk_role_job_apply(p_job_id bigint) → void` — **VOLATILE; the bulk-role-assignment core**. Processes ONE `bulk_role_jobs` row (locked `FOR UPDATE`) inside the worker's single job transaction. **Re-derives authority LIVE** (no enqueue snapshot): actor perms+scope from `admin_effective_authority`, the role's CURRENT perms from `admin_role_groups`. **Both job-level Rule A arms are GRANT-only (gated on `v_job.op = 'assign'`)** — they whole-job-error before the loop only for assigns; for `op='revoke'` they are SKIPPED (a revoke grants nothing, so neither the actor's perm set nor scope-broadening applies), matching the single-revoke handler `RemoveMember`, which applies NEITHER arm. Rule A (perms) — on an assign, if the actor (non-Super, via `admin_is_super`) no longer holds ALL of the role's perms → job-level `status='error'`, return (no writes). Rule A (scope) — companion assign-only check: `admin_scope_within(actor, v_job.scope_type, v_job.scope_id, v_actor.scope)` (V040: uses the job's real scope, not `NULL,NULL`) — rejects an OU-confined actor granting a scope broader than their own reach → `status='error'` (BZ068 / self-broaden). Revoke is fully guarded **per-target** by the loop's `admin_can_reach` (reach/OU) + `admin_protection_check` (domination/self/last-SA): an OU-confined or perm-poorer actor CAN bulk-revoke; over-reach is blocked per-target, not whole-job. Then loops `user_ids` **RESUMING at `processed`** (`FOR v_i IN processed+1 .. cardinality`; `results` is append-only — a crash/retry never re-stamps applied grants). Each target runs in a per-target savepoint `BEGIN…EXCEPTION`: Rule B (scoped actor + out-of-domain target → `blocked:out_of_scope`); else `assign` → `admin_protection_check(...,'assign_role',...)` + upsert with **`scope_type=v_job.scope_type, scope_id=v_job.scope_id`** (V040: the job's uniform OU scope is stamped onto every `admin_role_assignments` INSERT/UPSERT row; `xmax=0` → `assigned`/`updated`), or `revoke` → check `'remove_role'` + delete (`revoked`/`not_member`). Caught codes map to reasons: BZ001→`sod_conflict`, BZ065→`domination`, BZ066→`self`, BZ064→`last_super_admin`. `-- deps:` `admin_effective_authority`, `admin_is_super`, `admin_protection_check`, `admin_scope_within`, table `bulk_role_jobs`. Test: `tests/bulk_role_job_apply.pg`. |
| `reducers/access_review_start.sql` | `access_review_start(p_actor bigint, p_name text, p_domain_scope bigint) → bigint` — **Access Reviews: campaign start**. Creates one `access_review_campaigns` row (status `open`, domain-scope-confined when `p_domain_scope > 0`) and snapshots every in-scope `admin_role_assignments` row into `access_review_items` (point-in-time, no FKs on the snapshot columns by design). **V044 (JIT D3):** also snapshots `eligible` + `activated_until` from each assignment so reviewers recertify standing eligibility — a dormant-eligible admin appears in the campaign with their full JIT state. Returns the new `campaign_id`. Writes an audit row. Raises NO BZ code — empty-name validation is Go-side (HTTP 400). `-- deps:` none (base tables). Test: `tests/access_review_start.pg`. |
| `reducers/access_review_decide.sql` | `access_review_decide(p_actor bigint, p_campaign_id bigint, p_item_id bigint, p_decision text, p_note text, p_domain_scope bigint) → void` — **Access Reviews: single-item decide**. Updates one `access_review_items` row (`decision ∈ keep|revoke`, `decided_by`, `decided_at`, `note`); domain-scope-confined. Guards: BZ060→404 (campaign or item not found), BZ061→403 (out of scope), BZ062→409 (campaign closed), BZ063→409 (SSO-revoke blocked), **BZ069→403 (self-certification — an actor whose own access is under review may not decide on their own item; SoD enforcement, not just the UI's cosmetic self-review tag)**. Writes an audit row. `-- deps:` none. Test: `tests/access_review_decide.pg`. |
| `reducers/access_review_decide_bulk.sql` | `access_review_decide_bulk(p_actor bigint, p_campaign_id bigint, p_item_ids bigint[], p_decision text, p_domain_scope bigint) → jsonb` — **Access Reviews: bulk decide**. Applies `p_decision` to the specified `p_item_ids` in one UPDATE; bulk REVOKE silently skips SSO items (so one SSO row can't fail the batch); **a self item (`user_id = p_actor`) is ALWAYS skipped (SoD self-certification guard, mirrors `_decide`'s BZ069)**. Returns `{applied, skipped}`. Same campaign guards as `_decide`: BZ060→404 (not found), BZ061→403 (out of scope), BZ062→409 (closed). Writes one summary audit row. `-- deps:` none. Test: `tests/access_review_decide_bulk.pg`. |
| `reducers/access_review_close.sql` | `access_review_close(p_actor bigint, p_campaign_id bigint, p_ip inet, p_domain_scope bigint) → void` — **Access Reviews: campaign close (the atomic apply)**. Locks the campaign row, sets `status='closed'`, then for each `decision='revoke'` item: DELETEs the live `admin_role_assignments` row **only when it still exists AND `granted_by IS NOT NULL`** (SSO-managed assignments are skipped — is_sso=true items are never applied), and stamps `applied_at = now()` ONLY on the rows where the DELETE matched. A `decision='revoke'` item with `applied_at IS NULL` after close means the assignment became SSO-managed, moved out of scope, or was already deleted elsewhere — not applied, but not an error. Guards: BZ060→404 (campaign not found), BZ061→403 (out of scope), BZ062→409 (campaign already closed). Writes an audit row per revoked assignment. `-- deps:` none. Test: `tests/access_review_close.pg`. |
| `schema/047_dlp_consolidate.sql` | Historical DLP consolidation origin (wired in by `V075`; canonical `dlp_check()` now lives in `reducers/dlp_check.sql`, `V337`) |
| `schema/048_system_config_triggers.sql` | `get_system_config()`, `set_system_config()`, config NOTIFY trigger; wired in by `V073` |
| `migrations/V076__collapse_mailbox_type.sql` | Collapses `mailboxes.type` to `personal`-only; migrates old `distribution`/`shared` rows |
| `schema/051_user_app_entitlements.sql` | `user_app_entitlements` table — per-user app access overrides (default-allow; absent row = allowed); wired by V077 |
| `migrations/V077__user_app_entitlements.sql` | B8 effective capabilities: creates `user_app_entitlements` (B8.1) and loads `effective_capabilities` reducer (B8.2); future B8.3–B8.5 steps append `\i` lines here |
| `reducers/account_scope.sql` | `account_scope(p_mailbox_id) → TABLE(mailbox_id, user_id, domain_id)` — **ADR-003 resolver seam**: the one place the mailbox→user→domain mapping lives. STABLE, one SELECT off `mailboxes`. Returns `user_id` AS-IS (NULL for shared/resource mailboxes) and zero rows for an unknown mailbox. Reducers needing the user/domain behind a mailbox call this instead of hand-joining `mailboxes` (which re-introduces the `user_id`/`mailbox_id` confusion + the `user_id IS NULL` edge). Each caller declares `-- deps: account_scope`. |
| `reducers/provision_account.sql` | `provision_account(p_email, …, p_create_only=>FALSE) → JSONB` — **the ONE provisioning seam**: creates (or explicitly upserts) a person + primary personal mailbox (+ optional aliases). `p_create_only=TRUE` is the atomic admin/CSV insert-only mode: any match by AD GUID, SCIM external ID, or folded email raises 23505 before password, enabled/profile, source, mailbox, or alias mutation. Directory/SCIM writers retain the explicit upsert default. Resolves `domain_id` from the email domain; directory-sync sources do not auto-vivify and raise **BZ056** for unknown/non-local domains. Derives `username`, sets required user columns, creates/self-heals the primary mailbox, and upserts local aliases. Returns `{user_id, mailbox_id, domain_id, username, created}`. **BZ072** invalid email. |
| `tests/provision_account.pg` | pgTAP — new person + primary mailbox (username derived, domain_id resolved, type personal, is_primary, explicit quota survives the quota-defaults trigger); **divergent ids** (mailbox-id sequence forced ahead so `user_id != mailbox_id` is observable); idempotent re-provision by email (no duplicate, fields updated, still one primary); alias upsert (local aliases attach; non-local + primary-address + case-duplicate skipped; cross-local-domain alias resolves its own domain_id; re-upsert no-op); **directory-sync domain guard** (ad/scim into an unknown or non-local domain raises BZ056 and creates no domain; the local path still auto-vivifies). |
| `tests/_fixtures.sql` | **ADR-003 pgTAP fixture helpers (test DB only — NOT a reducer, never shipped in a migration).** `mk_account(p_label) → mailbox_id` creates a user (id from a 70000+ sequence) + its primary mailbox (id from a DISJOINT 90000+ sequence) so `user_id != mailbox_id` ALWAYS; `mk_shared_mailbox(p_label) → mailbox_id` creates the `user_id IS NULL` shared case. Loaded into `mailserver_test` by `scripts/load-test-schema.sh` after the reducer passes. Divergent ids by construction are the regression guard for the `user_id`/`mailbox_id` bug class. Self-tested by `tests/_fixtures.pg`. |

**ADR-003 step 2 (mechanical rename) — DONE.** The account-scope reducer parameter is now `p_mailbox_id` everywhere in `reducers/` and `schema/` (was `p_account_id`). Pure rename, reducer-internal only: Go (`SELECT fn($1,…)`) and pgTAP (`fn(900,…)`) call positionally, so no call-site/test edits, suite unchanged (86 files / 626 tests). `p_viewer_id`/`p_user_id` (the distinct user-keyed concept) untouched; `parseAccountID`/the Go `accountID` var untouched (the JMAP wire word stays). V316 installs the two calendar scope renames on existing databases. Also surfaced+fixed: a pre-existing botched-step-1 vestigial trailing `p_mailbox_id BIGINT DEFAULT NULL` param on `calendar_check_conflict`/`calendar_book_resource` (never passed by any caller, undocumented) collided with the renamed leading param — renamed the trailing one to its true meaning `p_owner_mailbox_id` (an optional owner filter).

**ADR-003 step 3 (divergent-fixture sweep) — DONE.** Every `INSERT INTO mailboxes (id, user_id, …)` in `tests/*.pg` now uses **divergent ids** (`user_id != mailbox_id`) — the coincident-id fixtures that masked the entire bug class are eliminated. Two paths: (1) the shared `mk_account`/`mk_shared_mailbox` helpers (`tests/_fixtures.sql`) for tests that adopt them; (2) explicit disjoint literals (the owning user shifted into a `1NNNNN` range, the mailbox id left unchanged) for the rest. Every assertion is preserved; the suite stays green WITH divergent ids, proving no masked `user_id = p_mailbox_id` bug remains. The user-keyed-vs-mailbox-keyed cases are the strongest de-masking: `effective_capabilities`/`newsletter_bundles_list` (mailbox-keyed, resolve the user via `account_scope()` for the entitlement/opt-out lookup), `send_read_receipt`/`jmap_email_submission_set` (carry BOTH a mailbox id and a user id), `recall_message` (`p_recaller_user_id` + `p_recaller_mailbox_id`), `send` (`p_user_id` + `p_mailbox_id`). **The sweep also exposed a masked bug it was designed to catch:** `calendar_free_busy_multi`'s access gate probed `users WHERE id = p_account_id` — but `p_account_id` is a mailbox id, so under divergent ids it matched zero rows and spuriously raised BZ006, silently breaking batch free/busy. Fixed to `mailboxes WHERE id = p_account_id` (BZ001, matching `calendar_free_busy`'s siblings); regression-guarded by `tests/calendar_free_busy_multi.pg`. Suite: 88 files / 639 tests (was 87/636 — +1 file/+3 assertions for the `calendar_free_busy_multi` guard).

**ADR-004 (org-wide, address-aware directory) — Half B DONE** (`docs/adr/ARCH-004-directory-org-scope.md`). A setjoin deployment is exactly ONE organization; domains/forests are mail-routing + AD-sync boundaries, NOT tenant boundaries. The `u.domain_id = <home domain>` filter is **removed** from `gal_search`/`directory_members`/`directory_search`; the org-wide visibility rule is now a single seam `directory_visible_users(p_mailbox_id)` (+ `directory_address_set`) in `reducers/directory_browse.sql`, consumed by all four directory reducers so they can't drift. The GAL/directory is address-aware: searches across `users.email` ∪ `aliases.email` ∪ `users.ad_upn` and returns the full address set on each card (Exchange parity). Suite 639 → 647 (gal_search 6→10, directory_browse 4→8). **AD-sync gap flagged (NOT fixed here — verify-only per the plan):** `mailserver/internal/ad/sync.go:255` writes `INSERT INTO aliases (user_id, alias, domain_id) … domains.domain_name`, but the `aliases` schema is `(mailbox_id, email, domain_id)` and the `domains` column is `name` — so the proxyAddresses→aliases path is currently broken (wrong columns; would error at runtime when `ad_sync_proxy_as_aliases` is on). It must INSERT `(mailbox_id, email, domain_id)` resolving `mailbox_id` from the synced user's primary mailbox and `domain_id` via `domains.name`. Tracked for the AD-sync owner; the directory read-side correctly unions whatever `aliases` rows exist.
| `tests/account_scope.pg` | pgTAP: 8 assertions — divergent-id personal case (`user_id 71001 != mailbox_id 91001`: proves the correct column is returned), NULL-`user_id` shared-mailbox case, domain resolution, exactly-one-row hit, zero-row miss. |
| `reducers/effective_capabilities.sql` | Two overloads. (1) `effective_capabilities(p_mailbox_id)` — STABLE resolver: computes per-user effective app + feature access (global toggle ∧ per-user entitlement); returns app flags plus feature flags including `assist`, `bundles`, and the default-on `external_labels` projection of `feature.external_sender_warn`. (2) `effective_capabilities(p_mailbox_id, p_device_id)` — device-aware overload (#2a): identical to (1) but appends an `offline` block via `offline_effective_policy(p_mailbox_id, p_device_id)`. Called by the JMAP Session handler when the JWT `DeviceClaim.ID` is present. `-- deps: offline_effective_policy`. |
| `reducers/offline_effective_policy.sql` | Returns effective offline access and cache policy for the authenticated mailbox and device from the shared snapshot resolver. |
| `reducers/offline_policy_list.sql` | `offline_policy_list() RETURNS JSONB` — STABLE admin list of all `offline_policies` rows as a JSONB array, priority DESC. No param (org table; handler RBAC enforces `mail.offline_policy`). |
| `reducers/offline_policy_get.sql` | `offline_policy_get(p_id BIGINT) RETURNS JSONB` — STABLE admin read of one `offline_policies` row. Returns NULL when not found (handler maps to 404). |
| `reducers/offline_policy_set.sql` | `offline_policy_set(p_actor_user_id, p_id, p_name, p_scope_type, p_scope_id, p_enabled, p_max_offline_days, p_require_approval, p_wipe_on_logout, p_priority) RETURNS BIGINT` — admin upsert. Validates `scope_type`/`wipe_on_logout` enums (BZ099), writes an `admin_audit_log` row, and `app_notify` a `capsChanged` event. Returns the row id. `-- deps: app_notify`. |
| `reducers/offline_policy_delete.sql` | `offline_policy_delete(p_id, p_actor_user_id) RETURNS VOID` — admin hard-delete. Guards the global-seed row (prevents deletion of the lone `scope_type='global'` fallback). Writes audit row + broadcasts `capsChanged`. BZ099 on not-found or global-seed guard. `-- deps: app_notify`. |
| `reducers/offline_devices_pending.sql` | `offline_devices_pending() RETURNS JSONB` — admin list of native devices awaiting offline approval (`offline_approval='pending'`; platform ∈ desktop/ios/android). Returns `[{id, user_id, platform, device_name, offline_approval, fingerprint_hash, offline_opt_in}]`. Org/admin read (handler RBAC via `mam.read`). |
| `reducers/offline_device_register.sql` | `offline_device_register(p_mailbox_id, p_device_fp, p_platform) RETURNS BIGINT` — native device registration upsert (offline-only; plain browser never calls this). Resolves or creates a `devices` row keyed on `fingerprint_hash = sha256(p_device_fp)`; upserts `user_devices` row (new rows land `offline_approval='pending'`, deny-by-default). R2: `user_id` from `account_scope(p_mailbox_id)`. `-- deps: account_scope`. |
| `reducers/offline_device_approve.sql` | `offline_device_approve(p_actor_user_id, p_device_id) RETURNS VOID` — admin approve: `pending|denied|revoked → approved`. BZ100 on illegal transition. Stamps `offline_approval_at`/`offline_approval_by`. Notifies user's push channel (`capsChanged`). `-- deps: app_notify`. |
| `reducers/offline_device_deny.sql` | `offline_device_deny(p_actor_user_id, p_device_id) RETURNS VOID` — admin deny: `pending → denied` only (an already-approved device cannot be "denied"; use revoke). BZ100 on illegal transition. Notifies user. `-- deps: app_notify`. |
| `reducers/offline_device_revoke.sql` | `offline_device_revoke(p_actor_user_id, p_device_id) RETURNS VOID` — admin revoke: `approved → revoked`. Pushes `offline.wipe` payload (fast path; durable deny is the `revoked` state itself) on the owner's shared `tag:{mailbox}` channel, which fans out to EVERY connected session — so the payload's `deviceId` is the TARGETING key. It is the canonical `devices.id` (`user_devices.device_id` FK) — the only id the client can read about itself (native secure store `'device_id'` / `X-Device-ID`); pushing `user_devices.id` would match nothing. `webmail/src/lib/offline/wipe.ts` fires the wipe only on the device whose own `devices.id` matches (a sibling no-ops). Guarded: a NULL `device_id` skips the push (durable revoked-state deny still holds) rather than emitting a NULL `deviceId` the client reads as all-devices. An absent `deviceId` is the explicit all-my-devices wipe. BZ100 on illegal transition. `-- deps: app_notify`. |
| `reducers/offline_device_wipe_ack.sql` | `offline_device_wipe_ack(p_mailbox_id, p_device_id) RETURNS VOID` — user wipe-ack (#2b, V041). Native client confirms it dropped the offline-core `'mail'` store + destroyed its key after receiving an `offline.wipe` push. Sets `user_devices.wipe_acked_at = now()` (audit trail / telemetry only; the durable deny is `offline_approval='revoked'`). `p_device_id` is the canonical `devices.id` the client echoes back from the push (keys `user_devices` on `device_id`, not `id`). R3: `user_id = account_scope(p_mailbox_id).user_id` in the same UPDATE WHERE as `device_id = p_device_id` — no TOCTOU. BZ101 on unknown device or owner mismatch. `-- deps: account_scope`. |
| `reducers/offline_effective_policy_snapshot.sql` | Resolve the winning user, group or global offline policy. `syncQoS` carries the device preferences, effective network and attachment ceilings, background admission, and policy sources. |
| `reducers/offline_policy_set_v2.sql` | Upsert the offline policy including background admission and network/prefetch ceilings. The ten-argument writer preserves those fields under a row lock. V313 removes the charging and rollout columns and former writer signature. |
| `reducers/offline_device_set_preferences.sql` | Set only opt-in to retain the current window and QoS, or supply the complete form to set a policy-capped window. The UPDATE checks the account-derived user and device together. An unknown mailbox or a missing or foreign device returns BZ100 without an audit or notification. |
| `reducers/offline_sync_policy_preview.sql` | Admin-only live preview over the same snapshot resolver. Actor scope is checked before target lookup and unauthorized substitutions return opaque BZ002. |
| `tests/connectivity_aware_sync.pg` | Tests effective MDM and per-device preferences, precedence, preserved settings, cross-user isolation, preview authorization and retired schema fields. |
| `tests/effective_capabilities.pg` | pgTAP coverage for default-allow, entitlement/global-toggle gates, feature projections including default-on `external_labels`, and account scoping |
| `reducers/check_user_app_entitlement.sql` | `check_user_app_entitlement(p_user_id, p_app)` — worker-owned SECURITY DEFINER entitlement authority for members and mailbox-less guests. Global app toggle ∧ explicit row; guest results additionally intersect `feature.guest_accounts` (missing/OFF denies). Absent member row allows, absent guest row denies; unknown/missing users deny. |
| `reducers/set_app_entitlement.sql` | `set_app_entitlement(p_target_user_id, p_app, p_enabled, p_admin_user_id)` — member entitlement CRUD + audit; BZ033 on missing user and BZ226 on guest targets because guest entitlements are profile-derived. |
| `tests/set_app_entitlement.pg` | pgTAP: 5 assertions for `set_app_entitlement()` (insert, audit row, upsert, second audit row, BZ033 for missing user) |
| `tests/check_app_entitlement.pg` | Exercises `effective_capabilities` as `setjoin_app` with divergent IDs, cross-account denial, shared mailboxes, member overrides and global switches. |
| `tests/guest_app_entitlements.pg` | pgTAP: guest/member user-id authority coverage, including explicit guest grants, default-deny, the `feature.guest_accounts` program-toggle intersection, and unchanged member default-allow while that guest-only program toggle is OFF. |
| `schema/052_newsletter_list_id.sql` | `messages.list_id` TEXT column, `normalize_list_id()` IMMUTABLE helper, partial index `messages_mailbox_list_idx`, and `feature.newsletter_bundles` toggle; wired by V078 |
| `reducers/newsletter_bundles.sql` | `newsletter_bundles_list(p_mailbox_id, p_limit, p_offset)` — STABLE computed bundle list grouped by `list_id`; excludes Trash/Spam and opted-out list_ids; backed by `Email/bundles` JMAP vendor method; wired by V078 |
| `tests/newsletter_bundles.pg` | pgTAP: 5 assertions for `newsletter_bundles_list()` (2 bundle rows, correct count, account scoping, opt-out exclusion, result shape) |
| `tests/read_receipt_privacy.pg` | pgTAP: 7 assertions — the Track A privacy guarantee centerpiece. `never` suppresses (even with consent) + records no `read_receipt`; `always` sends (ignoring consent) + records one; `ask`+no-consent declines + records none; `ask`+consent sends. **ADR-003:** `send_read_receipt` is now **mailbox-keyed** — the calls pass the account **mailbox id 90901** (not user_id 90001). Fixture uses **divergent ids** (user_id 90001 != mailbox_id 90901); ownership scopes by `mb.id = p_mailbox_id` and the policy is resolved off the sender user (90001) via `account_scope(90901)`. Passing the mailbox id where the old buggy signature expected a user id is the de-masking — a stray `mb.user_id = p_mailbox_id` predicate would now match zero rows and fail the suite. |
| `tests/quota_floor.pg` | pgTAP: 7 assertions (Wave 8, V090) — the non-negative FLOOR CHECKs and the deliberate ABSENCE of a quota ceiling. Floor: a forced-negative `used_bytes`/`sending_sent_today` UPDATE is REJECTED (`23514`), `used_bytes = 0` is allowed. Ceiling (no CHECK): an admin lowering `quota_bytes` below `used_bytes` is ALLOWED and `used_bytes` stays `>= 0`; lowering `sending_quota_day` below `sending_sent_today` is ALLOWED; a reconciliation SUM-overwrite stays `>= 0`. Divergent-id fixture via `mk_account`. |
| `tests/read_receipt_backstop.pg` | pgTAP: 6 assertions (Wave 8, V090) — the `read_receipt_never_guard` trigger. A DIRECT `INSERT INTO read_receipts` for a reader whose policy = `never` is REJECTED (`BZ073`); for `always` and `ask` it is ALLOWED (the trigger cannot decide `ask` from the row — no consent column — so it must not over-block); fail-open on a missing `message_id`; and `send_read_receipt()` end-to-end for an `always` user still works (its own INSERT passes the trigger) and records the row. Divergent-id fixture via `mk_account`. |
| `reducers/mailbox_effective_type.sql` | `mailbox_effective_type()` — STABLE admin-display role derivation from satellite tables |
| `tests/mailbox_effective_type.pg` | pgTAP: 4 assertions for `mailbox_effective_type()` across all role variants |
| `tests/mailbox_type_constraint.pg` | pgTAP: guards that `type='distribution'` is rejected by the V076 CHECK |
| `tests/expand_group_dynamic.pg` | pgTAP: dynamic expansion excludes group-backing mailboxes as members |
| `tests/shared_mailbox_no_type.pg` | pgTAP: send-as delegation works with `personal`-type shared mailbox |
| `tests/resource_no_type.pg` | pgTAP: resource role is `mailboxes.resource_type`, not `mailboxes.type` |
| `docs/standards/DATABASE_SECURITY.md` | R1–R4 rules with audit commands and correct/incorrect patterns |
| `docs/reducer-error-codes.md` | Error code registry (`BZ001`–`BZ031`+) |

---

## Features / Capabilities

### Mail tasks and reminders (V020)

Apply [V020](dbschema/V020__a08_mail_task_reminders_and_ref_separation.sql) after V019 with the direct DDL owner.
V020 takes the operator lock (21322, 21840) before the secondary lock (21322, 21845).
Only the isolated owner may upgrade populated catalogs. Other direct logins
must own empty users and mailboxes tables and see all their rows. The worker
must start and finish without CREATE on public. The transaction scrubs stored
flag subjects under worker ownership.

The [role provisioner](../scripts/provision-roles.sql) keeps reminder scans,
reminder dispatch and mail-work dispatch worker-only after every reload.
The worker owns the definers. Task, reminder, notification and journal
functions bind application objects to public and pin pg_catalog and public.
The migration checks each delivered signature, owner posture and runtime grants.
The scope checks in [the assignee suite](tests/tasks_assigned.pg) use
transaction-local app-owned functions and decoy relations. The assignee status writer also admits setjoin_app
with the authenticated user check. [Role assertions](tests/reminders_get.pg)
cover the final grants. The mailbox-scoped
partial unique index covers new message-derived task creations. The original SHA-256
key survives detachment and hard deletion but never appears in a task response.
[Task reducers](reducers/jmap_task.sql) check live mail access and both parts of
the message key before resolving duplicates. Other board members and assignees
receive no message reference. A user-triggered mail-work task keeps a subject
snapshot as its title. Only mail_work_action_links holds the shared reference.

Owner completion or cancellation clears follow-up fields after the last open
linked task, including any recurring successor. A change to a reminder instant,
unflag, Trash move or task closure cancels pending work and dismisses active rows.
Processing actions lock the source before the ledger and recheck its grant,
live state and Trash membership where applicable. Active keys are unique per
mailbox across pending, enqueued and processing work. Completed work cannot
block a new arm. A new snooze replaces unclaimed wakeups. A retry is inert
only while the same live reminder has a matching unclaimed wakeup.
Snooze reuses the original row and only a successful delivery bumps reminder state.
The Rust and SQL source filters intersect before limiting rows or mutating them.
On PG17 check the flag join across received_at partitions with EXPLAIN ANALYZE
and verify the scrub against a pre-V020 fixture. Rollback requires restoring the
pre-upgrade backup to recover scrubbed content.

### Newsletter bundles — list_id infrastructure (B5.1) + bundle query (B5.2)

- **`messages.list_id TEXT`** (`schema/052_newsletter_list_id.sql`, wired by V078) — normalized RFC 2919 List-Id header value (bare domain token, lowercase). Non-NULL ⇒ message belongs to a groupable newsletter bundle. Populated at delivery time by `deliver()` (via `p_list_id DEFAULT NULL` parameter) and `import_message()` (via `p_list_id DEFAULT NULL` parameter), both using `normalize_list_id()` to normalize the raw header value.
- **`normalize_list_id(p_raw TEXT) RETURNS TEXT`** — IMMUTABLE SQL function. Extracts the `<…>` token (RFC 2919 "Optional Label <list-id-namespace>" form) or lowercases/trims a bare value. Returns NULL on NULL input. Defined in `schema/052_newsletter_list_id.sql`.
- **Partial index `messages_mailbox_list_idx ON messages (mailbox_id, list_id) WHERE list_id IS NOT NULL`** — only indexes newsletter messages; the leading `mailbox_id` satisfies R1 auth-scoping per S12. Kept small by the partial predicate (only non-NULL rows).
- **`feature.newsletter_bundles`** toggle — default ON; seeds via V078. Absent row treated as TRUE by `effective_capabilities()` (B8.2).
- **Delivery integration** — `deliver()` (`deliver_group_vacation.sql`) accepts `p_list_id TEXT DEFAULT NULL` as its 28th parameter (after `p_depth`). The Go SMTP pipeline extracts the `List-Id` header and passes it. `import_message()` (`import_export.sql`) accepts `p_list_id TEXT DEFAULT NULL` as its 20th parameter for IMAP/EWS/M365 import paths. Both normalize via `normalize_list_id()` in the INSERT.
- **Parameter migration** — V078 drops the old 27-arg `deliver()` and 19-arg `import_message()` overloads (no `p_list_id`) that were replaced; without this DROP the overloads coexist and PostgreSQL cannot resolve ambiguous calls (42725).
- **B5.2: `newsletter_bundles_list(p_mailbox_id BIGINT, p_limit INT DEFAULT 50, p_offset INT DEFAULT 0) RETURNS JSONB`** (`reducers/newsletter_bundles.sql`, wired by V078) — STABLE computed query. Groups `messages` rows by `list_id` for `p_mailbox_id`'s mailbox (R1). Excludes: NULL `list_id` (non-newsletter), Trash/Spam-tagged messages, list_ids in the per-user opt-out set (`users.view_prefs->'newsletterOptouts'` JSON array). Returns `JSONB` array of `{listId, count, latestEmailId, latestReceivedAt}` sorted by `latestReceivedAt DESC`. Per-user opt-out mechanism uses existing `users.view_prefs JSONB` column (S12 "no new tables"). Resolves the owning `user_id` (for the opt-out lookup) via the `account_scope()` seam (ADR-003) — a shared/resource mailbox (NULL `user_id`) returns `[]`. Exposed as JMAP vendor method `Email/bundles` (`internal/jmap/handler.go`). Vendor flag `newsletterBundles: true` in Session capabilities.

### App entitlements (B8)

- **`user_app_entitlements`** (`schema/051_user_app_entitlements.sql`, wired by V077) — per-user access rows for `mail`, `calendar`, `contacts`, `tasks`, `chat`, `drive`, `meet`, and `notes`. Effective access intersects the explicit row with the global app toggle; guest results also intersect the guest-program toggle `feature.guest_accounts`. When the row is absent, members default allow and guests default deny, except `notes` (V012) which is fail-closed: an explicit enabled row AND `feature.notes` are both required, and Guests never receive Notes. `check_user_app_entitlement(p_user_id, p_app)` owns the user-level decision.
- **Index** `user_app_entitlements_app_idx ON (app) WHERE enabled = FALSE` — admin "who is blocked from this app?" scans hit only blocked rows.
- **B8.2** `effective_capabilities(p_mailbox_id)` resolves the mailbox owner through `account_scope` and calls `check_user_app_entitlement(user_id, app)` for each application. It returns application and feature flags. Mail honors explicit entitlements even without a global switch. The two-argument `effective_capabilities(p_mailbox_id, p_device_id)` overload adds the device-specific `offline` block. A missing mailbox raises `BZ001`.
- **B8.4** [V003](dbschema/V003__retire_mailbox_entitlement_wrapper.sql) retires `public.check_app_entitlement(bigint,text)`. The request gate already calls the user authority. A scoped mailbox read uses the invoker resolver. Missing or invisible mailboxes raise `BZ001`. A visible shared mailbox has no owning user and receives no personal app grants.
- During fresh bootstrap the administrator must own the ledger, see an empty user table and have no entitlement routines before reducer replay. For an installed V002 catalog the direct owner must verify the standard resolver bodies, dependencies and app and worker execution rights. V003 refuses changed definitions, grants and remaining callers. It drops only the verified wrapper with `RESTRICT` and records version 3 in the caller transaction. A current resolver without the wrapper is also valid. See the [operator rehearsal](../server/bins/mailctl/DOX.md#direct-database-commands-354).
- **B8.5 complete:** `set_app_entitlement(p_target_user_id BIGINT, p_app TEXT, p_enabled BOOLEAN, p_admin_user_id BIGINT) RETURNS VOID` (`reducers/set_app_entitlement.sql`, loaded by V077) — admin CRUD. Validates target user exists (raises BZ033 `entitlement_user_not_found` if not), upserts `user_app_entitlements` row, and appends one `admin_audit_log` row (`action='set_app_entitlement'`, `target_type='user'`, `target_id=p_target_user_id`, `after_state={app, enabled}`). The `app` CHECK constraint on the table rejects unknown values. VOLATILE. Used by `admin.AppEntitlementHandler.Set`. Admin REST surface: `GET/PUT /admin/users/{id}/app-access[/{app}]`.

### Notes (E03 / V012, #999)

- **Schema V012** (`dbschema/V012__notes_notebooks_sections_pages.sql`, generated from the reducer modules + DDL template): adds `notes_notebooks`, `notes_sections`, `notes_pages`, `notes_operation_receipts`, and `notes_audit_log`; all five use `ENABLE` + `FORCE ROW LEVEL SECURITY`. It also extends `user_app_entitlements_app_check` with `notes`, seeds the default-OFF `feature.notes` toggle, registers the V335 feature-registry projection (`registry_digest = ec5efd043d1476237a775674d19818a803f81df037d0a7de754799be446836fe`), and restates explicit runtime ACLs for upgrade paths where `provision-roles.sql` ran before V012.
- **Tables and invariants:** notebooks are `standard` or the single per-owner `quick_notes` container (partial unique index; title 1..200; structural trigger guards protect quick containers/default sections); sections belong to a notebook (`RESTRICT`, unique `(notebook_id, position)`, one default, `tree_version`); pages carry canonical v1 content (`doc`/`paragraph`/`text`/`bulletList`/`orderedList`/`listItem`/`taskList`/`taskItem`, marks `bold`/`italic`/`link`, 256 KiB/2000-node/32-depth/8-list-depth ceilings), derived `search_text` ≤64 KiB, `revision`, position rebalance/`tree_version` bumps, categories ≤20 × 64 chars, six-colour palette, and conflict-copy metadata (`conflict_of_page_id`, `conflict_base_revision`) with notebook-scoped conflict and owner-scoped copied composite FKs and detached-conflict base-revision cleanup; operation receipts key `(owner_user_id, operation_id)` with a 64-hex digest and closed outcome vocabulary; audit log is append-only with zero RLS policies and worker-only table/sequence grants (app has none).
- **RLS/helpers:** helper functions live in `sql/reducers/notes_helpers.sql` (codec/categories/title/colour/link/search/position helpers, `notes_account_active`, `notes_notebook_role`, `notes_audit_actions`) and `notes_audit_write.sql` (worker-owned SECURITY DEFINER audit append with actor GUC check and no content); policies use `notes_account_active`/`notes_notebook_role` plus owner predicates (`notes_notebooks_select` admits the owner directly for `INSERT ... RETURNING`; receipts require active Notes). Reducer files `notes_notebooks.sql`, `notes_sections.sql`, `notes_pages.sql`, `notes_page_position.sql`, `notes_tree.sql`, `notes_search.sql`, `notes_receipts.sql`, `notes_quick_notes.sql`, `notes_purge_user.sql`, and `notes_prune_operation_receipts.sql` are embedded verbatim into V012. Preserve historical migrations and deliver subsequent reducer changes in a forward migration.
- **Authority/transactions:** notebook/section/page writes lock `(owner, operation_id)` advisory, target section, and page/parent/subtree rows in deterministic order (scoped to locked sections); page delete locks every affected section (including conflict/copied reference holders) before locking descendants and referencing pages in ascending UUID order. Move tree-version expectations (including the same-section `expectedTreeVersion` shorthand) resolve inside the reducer after receipt replay; state bumps, audit append, and `app_notify` on the affected Notes channels commit in the same transaction. Stale save creates a conflict copy and bumps `tree_version` once, while `baseRevision` ahead of the current revision raises BZ335; replay of the same key/digest rebuilds the full first-response JSON shape and changed digest raises BZ339. Reads (`notes_tree`, `notes_page_get`, `notes_notebooks_list`) bind `p_user_id` to the actor GUC; page delete and user purge clear conflict metadata (and purge clears self-parent references) before FK `SET NULL`; empty standard notebooks project `"sections": []`; error band BZ334–BZ343 is documented in [reducer error codes](../docs/reducer-error-codes.md#BZ334).
- **Lifecycle:** `rust_admin_user_delete` and `scim_delete_user` call `notes_purge_user(bigint)` before deleting users (worker-only, clears notes tables + receipts); `notes_prune_operation_receipts(integer)` is the bounded retention sweep (worker-only). `scripts/provision-roles.sql` restates Notes table/sequence carve-outs, worker-only function revocation and `setjoin_worker` ownership of Notes SECURITY DEFINER helpers after blanket grants.
- **Tests:** `tests/notes_core.pg` (191 assertions, canonical codec/CRUD/search/quick-notes/conflict copy/idempotency/limits) and `tests/rls_notes.pg` (69 assertions, live denied/allowed writer and uniform 404 no-oracle); `tests/feature_toggle_registry.pg` uses the V335 digest. `server/tests/conformance/tests/reducer_concurrency.rs` adds C-01/C-02/C-03/C-04/C-07 database race proofs (no `40P01` deadlocks). `server/crates/domains/notes` owns the Rust codec/contracts/helpers; `server/crates/http-adapters/src/notes.rs` serves `/api/notes/*` (37 routes after V021, family 23, feature `feature.notes`).

### Notes sharing V018

[V018](dbschema/V018__notes_shared_members_attachments.sql) requires the complete
V001–V017 ledger. It preserves the Notes toggle, private and Quick Notes
containers, and V015 owner-only mail references. A temporary worker-owned
definer backfills and checks all creators under FORCE RLS before the new
guard makes them immutable. The runner drops it in the same transaction.

- Only owners manage structure or membership. Editors save through the
  worker-owned reducer. Conflict copies retain the notebook owner and
  credit the editor. The directory projection requires both current access
  and a page or authorized upload referencing the author.
- `notes_notebook_members` carries a numeric scope per membership lifetime.
  Effective updates rotate the private grant. One worker trigger journals
  updates and deletions, including cascades. Search returns the caller's
  scope and ACL version. Authorize each target before replay. BZ334 hides
  unavailable targets and BZ339 rejects obsolete grants. BZ344 reports an
  authorized stale precondition.
- `notes_page_attachments` is a separate FORCE RLS table and live GC root.
  A final publish locks sorted digests and catalog/GC rows before inserting
  references. Missing or purging bytes abort with BZ345. Confirmed copies
  use locked source references, fresh IDs and no inherited mail or uploader.
  Erasure revokes memberships, removes doomed roots and mail references,
  clears surviving attribution, then deletes owned content and receipts.
  Audit and revocation records remain.
- [Sharing tests](tests/notes_sharing.pg) cover replay, independent file
  grants, cascade and erasure. Use `REDUCER_UPGRADE_WORKTREE=1` with
  `scripts/guards/check-reducer-upgrade-delivery.sh` for uncommitted SQL.
  Source markers in V018 bind each definition to its canonical reducer.

### Outlook imports

[V021](dbschema/V021__notes_outlook_import.sql) embeds the E02 (#1036) reducers.
The preflight takes mailctl's (21322, 21840) operator lock and the V021
secondary lock (21322, 21850). Only an isolated migration owner or a direct
bootstrap login with unrestricted visibility of its empty users and mailboxes
can proceed. The migration login requires USAGE and SET on the worker role.
The worker must have BYPASSRLS without superuser privileges and must lack
CREATE on the public schema before and after the migration.
The app must lack superuser, BYPASSRLS and role creation.

Keep the three owner-scoped tables under mandatory FORCE RLS. Only the active
owner can see the batch, items or page source. The app has SELECT, INSERT and
UPDATE. The worker has SELECT and DELETE. Account erasure removes items, batches
and sources before pages. The package SHA-256 identifies request bytes and
never participates in blob retention. Invoker page reads require both runtime
roles to have EXECUTE on `notes_import_origin`.

Each write locks the operation before the batch. Creation serializes quota
admission per owner. Runs lock distinct source hashes in ascending order before
ensuring Quick Notes or locking a standard section, then lock pages by UUID.
Updates lock the observed section and recheck it and the page revision after
locking the page. A deleted target fails closed. The owner, source account key
and source item ID identify a single page. The SHA-256 digest covers normalized
title, canonical v1 content, normalized categories and color. Timestamp drift
alone is a duplicate. A changed digest requires explicit resolution in either
time direction. Copies inherit neither provenance nor mail references. A copy
entering a different shared notebook also omits the original page ID.

Only canonical v1 content can become a page. Unsupported fields, HTML bodies,
tag-like markup, attachment references and file paths quarantine the record.
Source identifiers are opaque and never used as paths. An invalid correction
leaves the quarantined record unchanged.

Raw JSONB text is limited to 256 KiB per item and 2 MiB per batch, including
corrections. Terminal states erase raw payloads. Batch counters, revisions,
receipt metadata, audit and notifications commit together. Invoker reducers call
`notes_authorized_replay` with the request batch ID and, for item commands,
the item ID. Creation alone has an empty target. Replay checks those IDs
against the receipt in addition to actor, entitlement, kind and digest, even
after pruning. Notebook operations retain V018 role, attachment and grant checks.
Worker-only
`notes_prune_import_batches` uses `notes_import_batches_retain_days` (default 30)
and removes terminal batches only. Source links clear the batch ID on pruning
and cascade on page deletion. See [pgTAP](tests/notes_e02.pg) and the
[HTTP contract](../server/crates/domains/notes/DOX.md#outlook-imports).

### Inbound delivery

- **`deliver()`** (`reducers/deliver_group_vacation.sql`) — full inbound delivery pipeline: alias → mailbox resolution, catch-all fallback, distribution group expansion (recursive, depth-guarded at 10), quota check, spam score threshold (from `system_config.spam_threshold`, default 5.0), tag assignment (Inbox or Spam), thread-ID computation, IMAP UID assignment, SPF/DKIM/DMARC results stored, inbound transport rules, retention tagging, journaling, smart mute check, first-time sender detection, anti-phishing flag propagation (`is_external`, `sender_display_name`, `is_name_spoof`, `is_first_time`), and a single `notify_state_change(mailbox_id, folder_tag_id)` at the mutation boundary (bumps email + tag state, pushes on `tag:{mailbox_id}` — this is also the fix for the historical missed-bump where delivery shipped a stale state token). **Attachment-metadata source (`p_source_message_id`/`p_source_received_at`, both DEFAULT NULL):** when set (local-delivery fan-out from `send()`, threaded from the sender's draft), the delivered copy gets the source's `message_attachments` rows copied onto its own `(message_id, received_at)` key — without this a locally-delivered copy had `has_attachments=TRUE` but zero `message_attachments` rows, so Email/get showed `attachments:[]`/`inlineImages:null` and cid: images rendered as raw text. NULL for genuine SMTP inbound (no prior rows exist to copy) and system sends (vacation/NDR/DSN). Threaded through group fan-out. Test: `tests/local_delivery_attachments.pg`. **`deliver_json(p_params jsonb)`** preserves the NULL result for ordinary group delivery. Moderation replay passes the held group ID and recorded envelope separately to `deliver_internal_v3` and requires a successful leaf delivery.
- **Storage quota — deliberately NO ceiling CHECK** (Wave 8, V090). `mailboxes.used_bytes <= quota_bytes` is enforced ONLY in the reducer layer: the race-safe guarded-WHERE increment in `deliver()` (`UPDATE … SET used_bytes = used_bytes + p_size_bytes WHERE id = … AND used_bytes + p_size_bytes <= quota_bytes` → `IF NOT FOUND THEN RAISE over_quota`) plus `check_quota()` pre-checks. A column `CHECK (used_bytes <= quota_bytes)` is **intentionally absent** because over-quota is a LEGITIMATE state (it's a *transition* invariant, not a *state* one — CONTEXT.md): an admin lowering `quota_bytes` below current `used_bytes` (`internal/admin/admin_mailboxes.go`, no `>= used_bytes` guard) and `startup_recovery()`'s reconciliation overwrite (`UPDATE mailboxes SET used_bytes = SUM(size)` — quota-unaware) both land legitimate over-states; a ceiling CHECK would reject them and turn a routine admin action into a constraint error. The same reasoning holds for the daily sending ceiling (`sending_sent_today <= sending_quota_day`, admin lower-the-limit + cron reset window). What V090 DOES add is the safe *floor* (`used_bytes >= 0`, `sending_sent_today >= 0`) — see the V090 migration entry. Do not "helpfully" add a ceiling CHECK; `tests/quota_floor.pg` asserts the admin-lower-quota and reconciliation over-states stay allowed.
- **Distribution group expansion** (inside `deliver()`) — detects a group via `EXISTS (SELECT 1 FROM distribution_groups WHERE mailbox_id = v_mailbox.id)` (the satellite table, not `mailboxes.type`) → `expand_group()` → recursive `deliver_internal()` calls per member. The group itself gets no message row. Depth guard at 10 hops.
- **Catch-all delivery** — if alias and direct-email lookups fail, `deliver()` falls back to `domains.catch_all_mailbox_id`.
- [Vacation auto-replies](reducers/mail_vacation_reply.sql) use a verified reverse path and the recipient's active mailbox settings. Internal senders receive the internal body. External senders follow `external_audience` and the owning mailbox's address book. The external body falls back to the internal version only when both external representations are absent. List, spam, discarded and suppressed messages cannot trigger a reply. The mailbox and lowercase sender share a rolling 24-hour limit across date changes. The reply claim, inline MIME handoff and created locators commit together. See [delivery tests](tests/vacation_delivery.pg) and [settings](reducers/set_vacation.sql).
- **Smart mute** (inside `deliver()`) — checks user's Muted tag and matching rules; moves thread to Muted tag if active.
- **First-time sender flag** — `deliver()` sets `messages.is_first_time = TRUE` when `from_addr` has no prior message in this mailbox; controlled by `app.skip_external_sender_first_time` session var.

### V036 upgrade

Apply the migration and verify the [operation contracts](reducers/CONTRACTS.md#v036-concurrency-and-signed-decisions)
before starting new writers. The V036 [rehearsal](../server/bins/mailctl/DOX.md#direct-database-commands-354)
checks stale rebinds, concurrent retention decisions, both historical
Exchange signature formats and UTC partition creation. Reissue previews
when a V035 source rebind recorded an empty field list for a person with
governed fields. Re-authenticate for a stricter approval policy or request
a new link after expiry. Keep the original actor and existing delegation
assignments. Stop new-format writers before rollback and keep readers and
trusted public keys for any already committed v2 evidence.

First verify the [cluster parameter grants](../docs/guides/UPGRADE.md#function-settings-before-v036)
for `setjoin_owner`. Keep function declarations, dispatch settings and
runtime grants intact. An owner-only retry cannot issue a missing cluster grant.

In the [populated rehearsal](../server/bins/mailctl/tests/v036_upgrade.py),
check the [identity batch grants and retries](#identity-batch-retries-in-v036)
before reducer reload. Cover a partially applied page, a completed page
and the SCIM wrapper. Verify that a cached numeric [root query](#jmap-mailbox-rfc-8621-2)
requires a refresh even at the same mailbox counter.

1. Pause submission, queue drains, scheduled release, Webcal fetches, EAS
   enrollment and wipe writers, Drive writes, Object Lock workers and
   destructive blob cleanup. Keep
   approval releases paused until all referenced MIME is available. Budget
   for exclusive queue locks, a temporary copy of hot rows, the table and
   index rewrite and its WAL. Drive repair uses READ COMMITTED, shared locks
   on versions and manifests, and one transaction advisory lock and one
   row lock per distinct retained GXP content key. Check capacity for
   those locks and the temporary key list before applying.
2. Reconcile the two queues by ID and non-null deduplication key. Check
   historical delivery evidence before acting on any apparent loss. Inspect
   both owner and delegated pending or approved requests. Check canonical
   blob metadata, GC state and the backing objects, including exact prefixed
   keys. Use the locked recovery path for eligible roots. Escalate missing,
   malformed or purging objects without manufacturing MIME or replaying mail.
3. Apply [V036](dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql)
   as the direct migration owner. Pause bank imports for the
   [full-invoice index build](erp.DOX.md#v036-allocation-and-migration).
   A duplicate allocation aborts the transaction. Preserve the records and
   reconcile them against independent evidence before retrying. The existing
   reference constraint and full invoice FK index must both remain intact.
   The migration validates both queue layouts and shared
   ID defaults, rejects collisions and compares every hot row before and
   after `SET LOGGED`. Hot staging accepts only pending or deferred rows.
   Resolve incompatible states before retrying a rejected migration. The cold
   queue holds pre-upgrade senders, stale startup resets and failed delivery
   confirmations as `uncertain`, preserving the original attempt count, timestamps,
   envelope and diagnostic. Avoid automatic resend, bounce or deletion.
   V036 leaves historical multi-tag messages intact.
   Reconcile suspected historic COPY loss from independent evidence.
   Allow for the `ALTER TABLE` lock on `messages` and its partitions.
   The optional IMAP APPEND Message-ID requires a new nullable text column
   without a default. The upgrade neither scans message bodies nor rewrites
   previously stored IDs. A pre-existing column, even one of the same type,
   stops the upgrade. Resolve the unexpected schema before retrying.
   The migration also requests an exclusive lock on `eas_device_partnerships`
   and validates its [policy and wipe protections](DOX.md#provision-and-remote-wipe).
   While forced RLS and the V035 guard remain active, the migration worker
   marks previous activation on historical keys of two or more. It compares
   the original evidence and leaves every unknown binding null. After the
   upgrade, a superseded odd offer can raise the key floor without activation.
   Provisioning must never infer history again.
4. For each verified subscription, calendar and mailbox owner match, the
   migration supersedes old fetch claims and clears HTTP validators so the
   next refresh gets a complete feed. Missing event ETags and affected
   master tags are repaired together. Changed calendars advance state and
   publish a resync. Mismatched owners receive no repair.
5. [Drive retention](#drive-version-checkouts) repair runs once under the
   worker role. It reserves physical keys in scope and digest order, locks
   the matching rows, then reads current policy and acknowledgements again.
   Retain the longest finite deadline. A legacy date alone cannot prove
   compliance mode. Live compliance keys and keys with non-finite evidence
   need a new acknowledgement. A valid governance receipt survives a term
   extension and the remaining interval stays pending. Unretained history,
   settled expired windows, previews and Chat-only keys remain untouched.
   Resume the compatible Object Lock worker to settle pending keys.
6. Reapply role provisioning twice and verify the [permissions and checks](DOX.md#mail-integrity-and-upgrade-v036).
   Deploy compatible SMTP, IMAP and cleanup workers together. Verify protected
   heads, durable commit settings, both persistent queue heaps, the shared
   sequence and object availability before resuming producers and delivery.
   Each ID default must be exactly one `nextval` of the permanent sequence
   owned by `outbound_queue.id`. Keep increment and cache at one and cycling
   off. If `is_called` is false, `last_value` is the next ID. Otherwise add
   one. It must exceed both queues' maximum ID and fit the sequence bounds.
   Provisioning checks those conditions without advancing the sequence.
   Reconcile rows and restored sequence metadata before retrying any rejection.
   Resume destructive GC last. Repair forward after a failed upgrade and
   retain logged storage.

### Outbound sending

- **`send()`** (`reducers/send.sql`) — full outbound pipeline: NULL-safe mailbox ownership check (shared mailboxes have `user_id NULL`), send delegation (`mailbox_delegates` with `send_as` or `send_on_behalf`), exact from-address authorization by grant, daily sending quota (reset by cron), pre-approval blocking DLP check (runs before external-send approval hold after mailbox/from/quota checks; rejects via `BZ005` with zero hold/notification/Sent/quota/queue side effects and snapshots `dlp_attachments` onto `approval_requests.payload`), per-identity signature injection, per-identity auto-BCC, per-identity reply-to, current-policy DLP evaluation after Sent insert and upon approval release (`dlp_check_outbound()`, resolving attachments from snapshotted payload, mailbox-bound draft rows, or privileged `app.smtp_dlp_attachments` GUC while keeping ordinary approvals free of DLP override authority), outbound transport rules (`apply_rules()` outbound side), retention tagging, journaling, saves Sent copy, local-recipient short-circuit (direct `deliver()` instead of SMTP round-trip — passes `p_source_message_id`/`p_source_received_at` through so the delivered copy inherits the draft's `message_attachments` rows; both DEFAULT NULL, supplied by `jmap_email_submission_set` and carried in the external-send approval replay payload), queues external recipients to `outbound_queue_hot` (immediate) or `outbound_queue` (scheduled/deferred), quota increment, and one `notify_state_change` per retained Sent copy (bumps email + tag state, pushes on `tag:{mailbox_id}`).
- **Send delegation** uses the [V025 authority and Sent rules](#delegated-send-v017). [Authorization tests](tests/send_authz.pg) cover the shared primary, aliases and missing grants.
- **Per-identity settings** — `aliases` table holds `signature` (auto-appended to body), `reply_to` (auto-BCC alias), `bcc_send` (auto-BCC address); all applied in `send()` steps 2.5+.
- **Daily sending quota** — `mailboxes.sending_quota_day` / `sending_sent_today`; reset daily; enforced before message is enqueued.
- **DLP check** — `dlp_check()` (`reducers/dlp_check.sql`, wrapped by `reducers/dlp_check_outbound.sql`, V337; originally `schema/047_dlp_consolidate.sql`, wired by V075) evaluates all enabled `dlp_policies` (regex + keyword + attachment filetype/size, per-domain or global, priority-ordered). Returns `(violated, policy_id, action, reason)`. Actions: `block` (`BZ005` → rejects pre-hold or rolls back send/release), `quarantine` (moves Sent copy to `Spam` on commit/release), `notify_admin` (flags `spam_headers.dlp_flag` on commit/release). Nonblocking verdicts log to `dlp_violations` only when committed (`p_message_id IS NOT NULL`). Enforces a cooperative 500ms wall-clock budget via `clock_timestamp()` checks between and after operations (raising `57014` without altering caller `statement_timeout`, whose command-level deadline remains owned by the caller/executor).
- **`send_read_receipt(p_mailbox_id, p_message_id, p_recipient_email, p_consent DEFAULT FALSE)`** (`reducers/send.sql`) — queues an RFC 3798 MDN (read receipt) for display notification; deduplicates via `read_receipts` table; inserts an inline RFC 5322 MIME report into `outbound_queue`. **ADR-003: mailbox-keyed.** `p_mailbox_id` is the caller's account **mailbox id** (the `parseAccountID` currency), never a `users.id`. **Ownership is established once** by the leading `PERFORM 1 FROM messages m JOIN mailboxes mb ON mb.id = m.mailbox_id WHERE m.id = p_message_id AND mb.id = p_mailbox_id` check (R1/R3; raises **BZ002** `forbidden` when the message is not in the caller's mailbox). The subsequent field fetch is keyed by `m.id = p_message_id` only. The sender **user** behind that mailbox — needed for the privacy policy, which is keyed by `users.id` — is resolved through the `account_scope()` seam (NULL for a shared/resource mailbox → `get_read_receipt_policy(NULL)` falls back to `'ask'`). **Track A privacy gate (the enforcement point):** after ownership it reads `get_read_receipt_policy(<resolved user_id>)` (V081) and HONORS EVERY policy value — `'never'` → returns `{status:'suppressed'}` and sends NOTHING even with consent; `'ask'` → returns `{status:'declined'}` unless `p_consent=TRUE`; `'always'` (or `'ask'` with consent) → sends and returns `{status:'sent'}`. So a buggy/hostile client cannot leak a receipt the recipient disallowed. The Go call site (`internal/jmap/handler.go`, `HandleReadReceipt`) resolves the caller's primary mailbox id and passes it (not `claims.UserID`). The prior 3-arg overload is DROPPED in the same file so the gate cannot be bypassed by resolving the older signature. (A latent pre-existing bug in the never-before-exercised MDN INSERT was fixed alongside: `outbound_queue` has no `size_bytes` column and `rcpt_addrs` is `text[]`, so the insert now uses `(message_id, from_addr, rcpt_addrs, raw_ref, status)` with `ARRAY[v_orig_from]`.) Covered by `tests/read_receipt_privacy.pg` (7 assertions, divergent ids: never/always/ask×consent + no-MDN-recorded checks).
- **JMAP Identity management** (`reducers/jmap_identity.sql`) — `jmap_identity_set_update()`: updates per-alias `signature`, `reply_to`, `display_name`. Create/destroy are no-ops (forbidden via JMAP). Ownership verified via `aliases.mailbox_id = p_mailbox_id` (the alias's mailbox is the caller's primary mailbox; `p_mailbox_id` is a mailbox id — never `mailboxes.user_id`).

### Scheduled Actions — deferred-action infrastructure (A6)

**"Intent deferred to a future moment", not a clock.** One infrastructure replaces the scattered per-kind timer reducers (snooze, scheduled-send/undo-send) and the never-firing reminder scan. Spec: `retired-docs:superpowers/specs/2026-06-16-scheduled-actions-design.md`. CONTEXT.md → ScheduledAction. Vocabulary: `scheduled_action`, `action_kind`, `fire_at`, **dispatcher**, **handler** — never "timer".

- **Tables** (`schema/053_scheduled_actions.sql`, V080): `scheduled_actions` (`id uuid`, `action_kind`, `fire_at`, `payload jsonb` (handler-private; the dispatcher never reads it), `status` {pending|enqueued|processing|done|failed}, `attempts`, `locked_until`/`locked_by` (crash-recovery lease), `last_error`, `dedup_key` (egress idempotency), `mailbox_id` (owner)) + the append-only `scheduled_action_log` (status transitions, `outcome` {claimed|done|failed|expired|retry}). Indexes: `scheduled_actions_due_idx (fire_at) WHERE status='pending'`, partial-UNIQUE `scheduled_actions_dedup_idx (mailbox_id, dedup_key)` on non-null keys for pending, enqueued and processing actions, `scheduled_actions_reclaim_idx (locked_until) WHERE status='processing'`.
- **Dispatcher** (`reducers/scheduled_actions_dispatch.sql`) — run by the Rust worker (`dispatch-scheduled-actions`, @every 1m) on its **privileged connection**. The worker connection performs cross-mailbox dispatch. The request pool uses mailbox predicates and forced RLS. Four functions:
  - `claim_scheduled_actions(p_worker_id, p_batch)` — the optimistic claim (`UPDATE … WHERE status='pending' AND fire_at<=now() … FOR UPDATE SKIP LOCKED RETURNING`). **Exactly-once**: two concurrent workers never claim the same row.
  - `reclaim_expired_scheduled_actions()` — a crashed `processing` row (expired `locked_until`) → back to `pending` (logged `expired`). Safe only because the `send` handler is idempotent (`send_handed_off_at` and `dedup_key`).
  - `run_scheduled_action(p_action)` — the thin kind→handler router (the ONLY place that knows kinds). **Adding a kind never edits the dispatcher** — it edits this switch + adds a handler. `BZ036` on an unknown kind. A `_test_outcome` payload key is a documented test hook (production payloads never set it).
  - `dispatch_scheduled_actions(p_worker_id, p_batch)` — reclaim → claim batch → run each → §5 status machine (ok→done; permanent_fail or attempts≥MAX_ATTEMPTS(5)→terminal failed; else re-pending with `fire_at = now() + LEAST(1min·2^attempts, 1hr)` exponential capped backoff). Appends `scheduled_action_log`.
- **Handlers** (one per file, each owns its failure contract; never inspect each other's payloads). Each returns `{status: ok|retry|permanent_fail, note}`:
  - `scheduled_action_send` rechecks the durable action and dispatches local and external recipients through the [V017 handoff](#delegated-send-v017). The action marker survives hot queue drainage.
  - **`scheduled_action_snooze`** (`reducers/scheduled_action_snooze.sql`) — clears the Snoozed tag and restores Inbox via `transition_message_location`. Pure DB, idempotent.
  - **`scheduled_action_remind`** (`reducers/scheduled_action_remind.sql`) — Locks the live event, task or flagged message. Inserts the initial ledger entry or updates the matching snooze, then routes the `jmap_reminder_state` bump + `{event:'reminder_fired',reminderId,…}` push through `bump_reminder_state` (the reminder seam — passing the bespoke event name + `{reminderId}` via its optional `p_event`/`p_detail`; no longer inlines `UPDATE mailboxes` + `pg_notify`). `-- deps: bump_reminder_state`.
  - **`scheduled_action_dsn`** (`reducers/scheduled_action_dsn.sql`, V091) — the **`dsn`** handler: the bounce Delivery Status Notification relocated out of the synchronous `outbound_queue` AFTER UPDATE trigger (`schema/013_queues.sql` — which now ONLY enqueues this action via `enqueue_scheduled_action('dsn', …)`, no inline `deliver()`). Loads the bounced queue row by `payload->>'queue_id'`, resolves the ORIGINAL SENDER via `resolve_identity(from_addr)` (address-aware — alias/UPN safe; non-local/unknown → `permanent_fail`, formerly a silent swallow), builds the **byte-for-byte-preserved** multipart/report MIME, and `deliver()`s it to the sender's PRIMARY mailbox email (NOT the raw `from_addr`, which `deliver`'s recipient resolution can't match for a UPN). Idempotent on reclaim via a deterministic DSN Message-ID guard + `dedup_key='dsn:'||queue_id`. A `deliver()` raise propagates → dispatcher `retry` (NEVER a bounce-status rollback — the bounce status was committed independently by the Go egress worker). `-- deps: deliver, resolve_identity`.
- **Writers** (`reducers/scheduled_action_enqueue.sql`): `enqueue_scheduled_action(p_kind, p_fire_at, p_payload, p_mailbox_id, p_dedup_key)` (defaults `send` dedup_key to the action id) / `cancel_scheduled_action(p_mailbox_id, p_kind, p_payload_match)` — the single front door callers use. `BZ036` bad kind, `BZ037` missing fire_at. Owner-scoped (R1/R2/R3).
- **Reminders surface**: `reminders` ledger (`schema/053`, UNIQUE `(mailbox_id, source_type, source_id, fire_at)` = fire-once), `mailboxes.jmap_reminder_state`. `reducers/reminders_scan.sql` `scan_due_reminders()` (cron `scan-due-reminders` @every 1m) enqueues `remind` actions for due sources (flag branch uses `messages.flag_reminder_at` on live flagged mail, **relative-duration VALARM triggers + RRULE recurrence are DEFERRED** — A6 fires absolute triggers + non-recurring fire-times only). `reducers/reminders_get.sql` `reminders_get()` (Reminder/get). `reducers/reminders_actions.sql` `reminder_dismiss` / `reminder_dismiss_all` / `reminder_snooze` (window actions; owner-scoped R3; `BZ038` not-found/ownership, `BZ039` past-snooze; bump+push via `bump_reminder_state`).
- **Admin**: `reducers/scheduled_actions_admin.sql` `failed_scheduled_actions(p_limit)` — cross-mailbox observability over terminal-failed actions ("why didn't my scheduled mail send"); admin-gated at the Go route layer (RequireAdmin, same model as `mailbox_effective_type`).
- **BZ codes**: BZ036 (bad action_kind), BZ037 (fire_at required), BZ038 (reminder not found/ownership), BZ039 (reminder past-snooze).
- [V005](#v005-retired-entry-points) drops the historical backfill. Use `message_snooze` and `message_schedule` for explicit writes. A tag alone does not authorize creating work.

### Exchange proxy addresses (V026)

[V026 / EX13-06](dbschema/V026__ex13_06_proxy_addresses_and_legacy_dn.sql)
stores mailbox proxies separately from delivery aliases. The mailbox domain
supplies the tenant. A composite foreign key enforces that binding on imports.
Each tenant owns one claim per lowercase lookup key. SMTP and SIP keep their
prefixes. Current and historical X500 names share a bare DN key with outer
spaces removed. Keep the original case for replies. Decode IMCEAEX once in
the [directory codec](../server/crates/domains/directory-sync/src/proxy_addresses.rs)
before calling SQL. Its routing domain never selects a tenant.

The [reducers](reducers/mailbox_proxy_addresses.sql) require both transaction
settings. FORCE RLS limits application SELECT to the enabled owner of the
selected active mailbox. The `SECURITY INVOKER` helpers
`mailbox_proxy_address_list` and `mailbox_proxy_address_resolve` serve only
the bound personal mailbox owner. For shared and resource mailboxes,
`setjoin_worker` queries `mailbox_proxy_addresses` directly.

Every `mailbox_proxy_address_set` caller, including the mailbox owner, needs
an active `users.create` assignment covering the target domain without an
object restriction. Ownership and delegation alone grant no write access.
The worker-owned writer locks role groups and assignments before users,
then locks the mailbox and rechecks its domain and owner. Direct application
writes stay denied after role provisioning. Changes advance the bound owner's
Identity timestamp, record a mailbox audit event and enqueue an identity
notification in the same transaction. Removing an absent key returns NULL
without any of these effects.

Only `SMTP` denotes primary SMTP. Each scheme permits at most one primary.
Setting a new LegacyExchangeDN preserves its predecessor as an X500 alias.
Both forms resolve to the selected mailbox's current primary SMTP address.
A missing primary or unmatched key yields NULL. This migration changes no
delivery routes or send permissions. See the [pgTAP cases](tests/ex13_06_proxy_addresses.pg)
and the [two-setting RLS probes](../server/crates/pg/tests/rls_full_matrix.rs).

### Delegated send (V017)

[V025 / EX13-05](dbschema/V025__ex13_05_delegate_send_decouple_and_sent_copy_flags.sql)
separates mailbox management from submission. FullAccess permits reading,
organizing mail and editing shared drafts. Sending as the target primary or
one of its aliases requires `send_as`. With `send_on_behalf`, select the
delegate's address or an alias on their enabled primary mailbox. The wire
uses the target as From and the delegate as Sender. Mailbox/get combines the
authenticated actor's grants once per tag. Only ownership or either explicit
send permission enables `maySubmit`. A grant that previously relied on
FullAccess needs an explicit send permission, including for deferred delivery.

At confirmation, agent calendar actions resolve `delegatedFrom` independently
of calendar write access. Only the resolved owner or a delegate with
`send_as` on that person's enabled primary mailbox can act as the organizer.
The resolved identity supplies the organizer name. Denials record `BZ002`.

V025 initially enabled both `message_copy_for_sent_as_enabled` and
`message_copy_for_send_on_behalf_enabled`.
[V035](dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql) changed both
column defaults to false and preserved existing values. Inserts that omit
both flags get delegate-only placement for both modes even though
`delegated_sent_policy` defaults to `both`. Adding a delegate leaves the
flags unchanged. This differs from the dual-copy default for new shared
mailboxes specified in #1548 Q2, #1553 and
[ARCH-044](../docs/adr/ARCH-044-unified-mailbox-primitive-and-orthogonal-policies.md).

The [policy trigger](reducers/mail_policy_write_guard.sql) accepts matching
flags on insert with policy `both`. An authorized sharing administrator can
change either flag through the worker-only
[`mail_delegation_policy_set`](reducers/mail_delegation_policy_set.sql).
A JSON patch preserves omitted settings. For [Exchange cutover](../server/crates/domains/mailboxes/RUNNER_EXCHANGE.md#ews-cutover-1563-1564-stage-b),
provision the target to match both source settings before freeze.

At handoff,
[`mail_sent_policy`](reducers/mail_sent_policy.sql) selects the flag for the
verified mode. A missing target, missing or unknown policy, or null flag for
the selected mode raises `BZ003`. An enabled flag preserves existing placement.
A disabled flag changes `both` to `delegate_only` for that mode. An existing `delegate_only`
policy stays private. With `shared_only` and a disabled flag, no destination
is permitted and submission fails with `BZ003`. Owners always keep their copy.
JMAP and agent responses omit personal Sent IDs on private handoffs.
See [authority, placement and attachment tests](tests/ex13_05_delegate_send_copy.pg).

The [migration](dbschema/V017__a03_shared_send.sql) requires exactly versions 1 through 16.
It adds Sent policy, Sender, grant UUID and the durable action handoff timestamp.
There are no new tables. Grants rotate on replacement. Only bound owners can
write grants through application RLS. An enabled, domain-authorized sharing
administrator manages unbound mailboxes through the worker and supplies a reason.
The policy trigger checks the worker, actor and stored domain. The setter restores
both transaction settings even when the command fails.

Keep V017 immutable. Deliver changes to its [registered reducers](reducers/README.md#v017-delegated-submission)
in forward migrations.
The registry includes the agent confirmation path and the live blob queries.
The application can request a sanitized owner schedule under both authenticated
scopes. Provisioning restores worker ownership of that entry point. It inserts
the action UUID and deduplication key together. The app caller cannot update a
send action through a worker-owned function. A redundant pending
action can be cancelled after another action handed off the same source. That
cleanup leaves the completed message, tags and journal intact.

The worker verifies the actor, selected mailbox and selector, then locks the
matching grant generation. It evaluates delegated transport rules and DLP before
allocating Sent UIDs. Each retained mailbox pays its own storage quota and receives
its own attachment metadata. The submitting mailbox pays daily quota once.
An applicable hold rules out delegate-only delivery. An unheld draft can still
be scheduled by its owner or sent with a shared Sent copy under either mailbox
litigation hold or domain retention hold. Delegated dispatch cannot retire a
held source. Inline staging checks whether litigation hold would mark the new
row held, and denial or expiry checks the stored row before deletion.

The shared audit
and DLP message columns stay null when the shared mailbox retains no Sent copy.
Delegate-only delivery uses the personal copy for queue evidence and a shared
audit record for first response. Publication always uses the submitting mailbox.

A due action reserves its handoff in the same transaction as delivery. Revocation
and grant replacement terminate stale work. Encrypted release requires matching
policy, wire and source evidence. Changed encrypted policy raises BZ005 and
leaves the request pending. Plain approval re-evaluates current policy from
the original recipients. Denial and expiry retire unchanged, unheld inline
stages. GC protects prepared wire in pending approval and scheduled action
payloads independently of the editable draft. Replay authority failures preserve the reviewer
decision as apply_failed. See the [verification and scope inventory](A03_VERIFICATION.md).

[V024](dbschema/V024__jmap_v017_delegate_rls_and_utc_date.sql) gives the authenticated
actor precedence over mailbox-only grant discovery. Owners issue grants as
themselves. Delegates see their own grants on the target. Email/get and its
audit both check live mail and lifecycle access. A decrypt audit requires a
non-deleted S/MIME encrypted message in the selected mailbox. Keys remain
actor-scoped. V024 grants Email/get to the application and worker and rejects
upgrades that would restore a revoked application grant. Draft, inline and
read receipt dates, deleted and live Email timestamps, scheduled submission
timestamps and the sending quota day use UTC.
See the [application-role and UTC cases](tests/rls_jmap_v017_delegate.pg).

### Scheduled send / undo send

- `message_schedule()` binds the exact source and worker evidence to a Scheduled membership and UUID-keyed send action.
- `message_cancel()` locks the pending action before source mutation. Editable sources return to Drafts. A submit-only inline cancellation deletes the exact source and returns `restore=memory`.
- **`undo_send()`** (`reducers/message_lifecycle.sql`) — retracts a single owner-scoped copy during its initial undo window. It claims the unexpired queue row or scheduled action before changing the message, removes Sent, restores Drafts and records the unsent [submission outcome](#policy-replay-and-protection). A worker release closes the window permanently. Legacy queue rows without a local key require an unambiguous wire id in that mailbox.
- `jmap_email_submission_set()` validates explicit envelope subsets and dispatches or schedules each authorized draft or inline creation. Worker preparation carries the verified identity, source fingerprint, processed raw reference, size and encryption flag. Only editable drafts accept success patches.
- **`jmap_email_submission_get()` / `_query()`** — the Scheduled view reads pending `send` `scheduled_actions` (`sendAt`=`fire_at`; `undoSendBefore`=`fire_at` when `payload->>'undo'='true'`), NOT `tags.timer_type`.

### Message snooze

- **`message_snooze()`** (`reducers/message_snooze.sql`) — B1: **two facts (§6)** — applies the mailbox's `Snoozed` system tag (exclusive `snooze` group, `is_primary=FALSE` so Inbox stays IMAP primary) AND enqueues a `snooze` `scheduled_action` whose `fire_at`=`p_until` (cancelling any prior pending snooze action first). The deferred-action dispatcher + `scheduled_action_snooze` wake it (via `transition_message_location`). `BZ030` not-found, `BZ031` past-snooze. State bump + push via `notify_state_change(account_id, Snoozed_tag_id)`.

### Message recall

- **`recall_message(p_message_id, p_recaller_user_id, p_recaller_mailbox_id, p_recall_source)`** (`reducers/recall.sql`) — gated by `feature.recall` toggle. Finds all **unread, local-domain** copies by RFC 5322 Message-ID, soft-moves each to Trash (`transition_message_location`, `p_notify=FALSE`), inserts a recall-stub notice in the recipient's Inbox, emits the bespoke `recalled` push on `tag:{mailbox}`, and records the TRUE `copy_count`/`cannot_count` (already-read copies) in the `message_recalls` audit row. Idempotent via `message_recalls` (PK on `message_id`). The structural gate is "a sent copy exists in `p_recaller_mailbox_id`" — the reducer touches only copies of a message the caller provably sent (see CONTEXT.md → *User-parameterized bypass*). **Caller-safe return (oracle closed):** `{ type: 'success'|'notFound'|'alreadyRecalled'|'disabled', recalled: BOOL }` — it deliberately does NOT return the global `copyCount`/`cannotCount` or the per-recipient list (under forgeable-Message-ID recall that is a cross-mailbox recipient-state enumeration oracle); the true counts live only in the audit row. **RESIDUAL BOUND (frozen, see `retired-docs:superpowers/plans/archive/2026-06-19-recall-harden.md`):** until a server-stamped correlation key exists (NEXT), recall stays **unread-only + local-only + soft-to-Trash + visible stub** — no read messages, no hard-delete, no remote. Message-ID is forgeable; do not widen. Sole caller: `internal/user/recall.go` (handler maps `type` → HTTP status). Schema: baseline `message_recalls` (archived `V074`).

### User signatures (A1)

- **`set_signature_default(p_user_id, p_sig_id, p_role)`** (`reducers/set_signature_default.sql`) — atomically makes one signature the default for new and/or reply mail (`p_role` ∈ new/reply/both/none), clearing the same role from the caller's other signatures so at most one signature holds each role. Ownership-scoped (R3): every statement filters by `p_user_id`; **BZ070** invalid role, **BZ071** signature not owned. `user_signatures` is not JMAP-stateful → no state bump. The `default_for` column ships in V082. **The Go `user/signatures.go` Put handler CALLS this reducer** (inside one transaction, after the upsert `RETURNING id`, whenever `default_for != 'none'`) — it is the role-clearing path, not the plain upsert, so the "at most one per role" invariant is enforced where the data is and concurrent PUTs can't both claim a role. Covered by `tests/signature_default.pg` (5 assertions: function exists, new-default flip clears the prior new default, reply default independent, cross-user write rejected with BZ071) and the Go `TestSignatureDefaultForRoundTrip` (round-trip + B-claims-new-clears-A invariant via the handler).

### All Mail (V010)

[The forward migration](dbschema/V010__all_mail_query.sql) and the [canonical reducer](reducers/jmap_email.sql) use the same `jmap_email_query` body. Passing `inAllMail: true` selects live messages in the authorized mailbox, including archived messages with no location. It excludes the system Trash, Spam and Quarantined tags and the quarantine group. Tag matches use the message ID and receipt timestamp. An unreleased, unrejected quarantine record covers that ID across receipt partitions in the same mailbox. User labels with similar names remain ordinary labels.

The filter intersects with the other criteria before counting, sorting and paging. An absent or false flag leaves the ordinary filter unchanged. Non-boolean values, including null, raise `BZ040`. The read uses the existing invoker and mailbox RLS. Counting and the ID page are two READ COMMITTED statements; the All Mail Webmail read re-fetches once before treating a count/page arithmetic mismatch as an unconfirmed response, and still fails closed if it persists. A single-statement snapshot remains a follow-up.

The older `public.all_mail(bigint)` entry is retained unchanged in V001 and has no production caller (#756): its direct SQL callers are the pgTAP examples/counters (`tests/tags.pg`, `tests/jmap_all_mail_rls.pg`) and the mailctl upgrade probe/snapshot (`server/bins/mailctl/tests/v010_all_mail_probes.sql`, `all_mail_upgrade.py`). The `all_mail()` helper in `server/crates/domains/rules/src/health/tests.rs` is an unrelated test-local rule builder. Before retiring the legacy entry, #756 still needs those probe/test callers migrated or removed, a recorded equivalence check (the legacy tag join intentionally omits tagless archived messages), and a forward migration that removes the function and updates its V001 preimage/ACL snapshot. Keep the entry and its counterexamples until then.

Apply V010 with the direct schema runner and the standard V009 ledger. On upgrade, the owner must recognize the prior or current function body and exact descriptor and grants. A missing or incompatible installed query stops the transaction. The empty bootstrap path checks ownership, visibility and absence of data before creating the reader. It grants execution to the application and worker roles. The operator lock, replacement, validation and ledger entry share the transaction. Leave V001 through V009 unchanged.

[Isolation tests](tests/jmap_all_mail_rls.pg) cover the real scoped read. [Upgrade rehearsals](../server/bins/mailctl/DOX.md#all-mail-rehearsal) cover rollback and retry.

### Rule audit metadata (V011)

[The forward migration](dbschema/V011__rule_audit_metadata.sql) delivers the 7 modified rule and rule-template reducers (`rule_config_create/10`, `rule_config_delete/2`, `rule_config_template_create/5`, `rule_config_update/11`, `rule_template_create/9`, `rule_template_update/11`, `rule_template_delete/2`) in place with byte-for-byte bodies matching `sql/reducers/`. Admin audit projections drop rule/template `name` and `category` and keep only structural metadata (`mailbox_id`, `is_transport_rule`, `enabled`, `priority`, `sort_order`, `source`). Denied rule/template/replay console routes record only `{actor_id, surface, operation}` via the accompanying `setjoind` binary changes.

Apply V011 through the direct schema runner on the standard V010 ledger (`[1..10]`). Preflight validates all 7 functions without `RETURN`-skip control flow: owner upgrades fail closed on missing routines, overloads, attribute/ACL drift, or mismatched SHA-256 hashes (accepting each function's pinned V010 or V011 `prosrc` hash); fresh bootstraps require absent target routines, five empty owned tables (`users`, `mailboxes`, `messages`, `rules`, `admin_audit_log`), and no non-system rows in owned `rule_templates` (V001 pre-seeds built-in `is_system = true` templates) under the same unrestricted bootstrap role assumption as V010. Top-level `REVOKE ALL ... FROM PUBLIC` and `GRANT EXECUTE ... TO setjoin_app, setjoin_worker` enforce ACLs idempotently on both paths, postcondition verifies OID invariance on owner upgrades, and a single top-level `INSERT INTO public.schema_migrations (version) VALUES (11)` commits with the runner transaction. Leave V001 through V010 and historical audit rows unchanged.

[Upgrade rehearsals](../server/bins/mailctl/DOX.md#rule-audit-rehearsal) cover predecessor rollback, retry, and negative admission checks.

### JMAP Email (RFC 8621 §4)

- **`jmap_email_get()`** — full Email object with body, keywords, tags, attachments.
- **`jmap_email_query()`** — filter: [`inAllMail`](#all-mail-v010), `inMailbox`, `text`, `from`, `to`, `cc`, `bcc`, `subject`, `body`, `hasAttachment`, `hasKeyword`, `before`, `after`, `minSize`, `maxSize`. Sortable; paginated. Total order (#223): the sort key, then `id` in the same direction (`tests/jmap_email_query_tiebreak.pg`, 12; the Rust inbox-list read in `server/crates/domains/jmap/src/email_list.rs` uses the same order, held equal by the conformance `email_list` oracle).
- **`jmap_email_changes(p_mailbox_id, p_since_state, p_max_changes)`** (offline #3 Part B) — real delta: queries `jmap_changes_journal` for rows newer than `p_since_state`, collapses create+update+destroy into minimal `created`/`updated`/`destroyed` sets (last-op-wins per `message_id`), applies soft `maxChanges` paging (returns `hasMoreChanges=true` when over limit — callers page forward). Raises **BZ011** (`cannotCalculateChanges`) when `p_since_state` < oldest retained row (pruned) or `p_since_state` > current (out of range), or when a `'resync'` sentinel is in the range (coarse-counter-only path forces full resync). Raises **BZ006** (`accountNotFound`) on unknown mailbox. `p_max_changes DEFAULT NULL` → no limit. `-- deps: jmap_changes_journal`.
- **`jmap_email_set_create()`** — creates draft messages with full RFC 5322 raw message generation.
- **`jmap_email_set_update()`** checks mailbox ownership for keyword and
  `mailboxIds` changes. From Inbox, Archive sets `mailboxIds/<Inbox ID>` to
  JSON null. A surviving user label can become primary. Undo sets that path
  to `true`. The newly added `location` wins over the label as the primary
  IMAP folder and restores `messages.folder_id`. Both patches use the live
  memberships, so Undo keeps labels added since Archive and leaves removed
  labels absent.
  If the tags and primary flags are unchanged (#219), the reducer leaves
  `message_tags`, IMAP UIDs and counters intact. Repeating the removal
  after an older whole-map Archive leaves a missing primary unset.
  The reducer acknowledges the message in `updated`. If no other field
  changed, it contributes no state bump, journal row or push. A batch
  with changes advances Email state once, journals each changed message and
  sends one push. See [Archive and Undo tests](tests/jmap_email_noop_update.pg).
- **`jmap_email_set_destroy()`** — two-step: move to Trash first; if already in Trash, soft-delete (`is_deleted = TRUE`).
- **`jmap_email_query_deleted()`** — lists soft-deleted messages for recovery UI with pagination.
- **`jmap_email_recover()`** — restores soft-deleted messages to Inbox with quota re-check.
- **`jmap_email_purge()`** handles an explicit purge in the authorized mailbox. GC rechecks raw references globally before reclaiming objects.
- **`purge_deleted_messages()`** handles [scheduled deleted-items retention](#deleted-items-retention-v007) under the worker role.
- **`append_email_change(p_mailbox_id, p_state_seq, p_message_id, p_op)`** (`reducers/append_change.sql`) — appends one row to `jmap_changes_journal` in the same txn as the state bump. `NULL` message_id → stores `message_id=0, op='resync'` sentinel (forces `cannotCalculateChanges`/BZ011 on the next read path). Deps: `jmap_changes_journal` (V042). Thin 5-arg shim over the generic `append_change(p_mailbox_id, p_datatype, p_state_seq, p_entity_id, p_op, p_collection_id DEFAULT NULL, p_resource_uid DEFAULT NULL)` (V095 generalized to all datatypes; V098 added the two trailing collection columns). The 5-arg signature was DROP'd so the 5-arg callers resolve to the 7-param-all-defaulted function; only the CalendarEvent/ContactCard journal triggers pass `p_collection_id`/`p_resource_uid` (V098).
- **`caldav_changes(p_mailbox_id, p_datatype, p_collection_id, p_since_token)`** (`reducers/caldav_changes.sql`, A4 wave 3) — the RFC 6578 per-collection sync-collection delta for the CalDAV/CardDAV bridges. Same future/pruned/resync-sentinel guards as `jmap_entity_changes` (returns `resync=true` instead of raising BZ011 — the handler renders `DAV:valid-sync-token` 403), but filtered to one `collection_id` and shaped for WebDAV: `{newToken, resync, changed:[{uid,etag}], removed:[uid]}`. created/updated → the LIVE row's uid+etag (`calendar_events`/`contacts` joined to `calendars`/`addressbooks` scoped by `p_mailbox_id`, R1); destroyed → uid from `jmap_changes_journal.resource_uid` (the live row is gone). Token = `entity_state(mailbox, datatype)` — mailbox-wide, so it may advance with no change to a given collection (RFC 6578-legal). Run under `CallScoped` (GUC == `$1`). Datatypes: `CalendarEvent` (collection = calendar_id) / `ContactCard` (collection = addressbook_id, resource_uid = vcard_uid). Deps: `jmap_changes_journal` (V098 collection_id/resource_uid), `entity_state`.
- **`prune_changes_journal(p_max_window_days, p_high_water)`** (`reducers/prune_changes_journal.sql`) — daily cron: deletes `jmap_changes_journal` rows older than `GREATEST(p_max_window_days, 30)` days (F7 retention invariant + RFC 8620 §5.3 30-day floor), then caps per-mailbox row count at `p_high_water` (covers All-window/`offline_window_days IS NULL` accounts). SECURITY DEFINER for cross-tenant DELETE. **F7 contract:** journal retention is clamped to `>= MAX(configured offline window)` and the RFC 8620 30-day floor. If an operator ever sets a client offline window LARGER than journal retention, that client's `Email/changes` beyond retention returns `cannotCalculateChanges` (BZ011) → the client falls back to a full windowed resync — slower but never lossy. Never shrink retention below the largest window in use.
- **Full-text search — plain GIN + tsquery (2026-07-04 queue-B #2).** The former pre-cut search ParadeDB/BM25 migration never ran against the live baseline (no `pg_search` extension anywhere); `jmap_email.sql`'s `text`/`body` filters and `jmap_thread.sql`'s `jmap_search_snippet_get()` were nonetheless rewritten to the ParadeDB-only `@@@`/`paradedb.score`/`paradedb.snippet` syntax with no fallback, so every full-text search threw `schema "paradedb" does not exist` on any real deployment. Reverted to the still-live `messages_{body,subject,from}_tsv_idx` GIN indexes (`V001__baseline.sql:9186/9242/9473`) + plain tsquery: `@@ websearch_to_tsquery('simple', …)`, ranked by summed `ts_rank(...)` (a plain-Postgres relevance signal, not BM25 — a documented product-quality tradeoff, not a defect); `jmap_search_snippet_get()` highlights via `ts_headline('simple', …)`. Test: `tests/fulltext_search.pg` (replaces the vacuous always-skip `pg_search_bm25.pg`). Same revert applied to `internal/kql/sql.go` (`plainto_tsquery`) and the admin `admin_ediscovery.go`/`admin_content_search.go` legacy keyword search (`websearch_to_tsquery`) — eDiscovery/content-search recall is lexeme/tokenized match (Exchange KQL parity), not BM25 relevance or CJK substring match (the `'simple'` config tokenizes a CJK run as one token, like an email address at '@' — an exact-token match works, a substring/partial match does not; `tests/fulltext_search.pg`'s CJK assertions pin this honestly).
All functions in `reducers/jmap_email.sql`.

### Deleted items retention (V007)

[V007](dbschema/V007__deleted_message_retention.sql) delivers the
[days resolver](reducers/effective_deleted_purge_days.sql), the
[deadline predicate](reducers/deleted_message_purge_due.sql) and the
[scheduled sweep](reducers/jmap_email.sql). Keep the canonical definitions
and forward migration consistent. The migration changes no stored setting
or mail. Preserve the worker-only exceptions for the sweep and deadline
predicate when [provisioning roles](../scripts/provision-roles.sql).

`mailboxes.deleted_purge_days` takes precedence. Only SQL NULL inherits
`system_config.deleted_items_purge_days`. The initial seed is 30. Accept
unencrypted whole JSON numbers and nonempty ASCII digit strings from 0
through 2147483647. An explicit zero disables this sweep. A negative
override or an unavailable, encrypted or malformed inherited value makes
the interval unknown. Keep the messages and omit the deleted-days field
from [session discovery](../server/crates/domains/jmap/DOX.md#deleted-items-discovery).
Independent compliance expiry, approved mailbox lifecycle operations and
authorized manual purges retain their own rules.

Eligibility begins exactly after the configured number of elapsed 24-hour
days from a finite `deleted_at`. Exclude protected rows before selecting up
to 1,000 candidates by deletion time, mailbox, message ID and receipt time.
An empty pass takes no mailbox write lock. Lock the setting, then mailboxes
in ID order, and recheck the current message version and its protections.
Recovery or a newer deletion timestamp invalidates the old candidate.
Check the complete partition key and mailbox again on DELETE.

Protect message and mailbox holds, the active detached-retained window,
hold policies and infinite or unexpired tags. An outstanding external-send
approval binds the mailbox, source ID and receipt instant. If the first
two match but the receipt time is unreadable, retain the candidate.
Skip a litigation refusal (`BZ015`). Other errors roll back the batch.
Only actual removals contribute raw references for the final global check.
Leave object reclamation to [blob GC](reducers/blob_gc.sql).

Use the [value and clock cases](tests/deleted_items_window.pg) and
[transactional sweep cases](tests/deleted_items_retention.pg) on disposable
synthetic databases. Keep the original [hold regression](tests/purge_deleted_messages.pg).

### JMAP Mailbox (RFC 8621 §2)

- **`jmap_mailbox_get()`** — tag/mailbox objects with roles, rights, unread counts, share permissions.
- **`jmap_mailbox_changes(p_mailbox_id, p_since_state)`** uses the numeric
  mailbox counter. An equal counter yields empty `created`, `updated` and
  `destroyed` arrays. A different counter raises `BZ011` and an unknown
  mailbox raises `BZ006`.
- Mailbox/set takes the mailbox lock before changing tags. For a non-null
  `parentId`, [`jmap_mailbox_parent_valid`](reducers/jmap_mailbox.sql) requires
  an acyclic chain to a root in that mailbox. The limit is 64 levels including
  the moved subtree. A missing property preserves the edge. Explicit null
  detaches the tag and can repair a cycle. Rejected moves alone cause no
  state bump or notification. Destroy locks the tag before testing live
  memberships and children. See [hierarchy tests](tests/jmap_mailbox_hierarchy.pg).
- **`jmap_mailbox_query()`** applies `name`, `role`, `hasAnyRole` and
  `isSubscribed` alongside the parent filter before counting and paging.
  Omitting `parentId` allows all levels. A concrete ID selects direct
  children. Both use numeric state, as do null and empty filters.
  Only an explicit `"parentId":null` selects roots and returns `state` as
  `root1-<mailbox counter>`, including `root1-0` at zero.
- **`jmap_mailbox_query_changes()`** returns empty `added` and `removed`
  arrays only for a matching state. Root queries require the exact current
  token. A missing, malformed, stale or legacy numeric root token raises
  `BZ011` (`cannotCalculateChanges`). Refresh the listing even at the same
  counter because older root results could include descendants. Other
  queries compare counters numerically and raise `BZ011` on mismatch.
  See [tree queries and state checks](tests/jmap_mailbox_query_tree.pg).
All in `reducers/jmap_mailbox.sql`.

### JMAP Thread (RFC 8621 §3)

- **`jmap_thread_get()`** — Thread objects grouped by `thread_id` with emailIds.
- **`jmap_thread_changes()`** — delta since state token.
- **`jmap_search_snippet_get()`** — ParadeDB highlighted search snippets.
All in `reducers/jmap_thread.sql`.

### JMAP Calendar (RFC 8621 calendar extension)

- **`jmap_calendar_get/changes/set_update`** — Calendar objects (color, timeZone, event counts). `reducers/jmap_calendar.sql`.
- **`jmap_calendar_event_get/query/changes/set_create/set_update/set_destroy`** — full CalendarEvent CRUD with attendees, recurrence, delegation, etag, conflict detection.
- CalendarEvent/query with both time bounds resolves moves, cancellations
  and exclusions in the selected mailbox. It returns each matching master
  once per calendar and breaks sort ties by numeric ID. The filtered total
  survives an empty page. One-sided searches compare stored rows and retain
  detached IDs. CalendarEvent/set keeps an omitted color, replaces a supplied
  color and clears it on explicit null. See [calendar tests](tests/jmap_calendar.pg).
- **`jmap_calendar_event_rsvp()`** — RSVP (accepted/tentative/declined) with ownership check. Optional `p_on_behalf_of` (delegate's users.id) flips the OWNER's attendee row only when the delegate holds a `mailbox_delegates` grant (`full_access`/`manage_calendar`) on the owner mailbox; else `forbidden`. NULL = self-RSVP. `reducers/calendar_itip.sql`.
- **`jmap_calendar_event_send_update()`** — A3: re-issue iTIP REQUEST. Bumps SEQUENCE + jmap_state, returns the `calendar_send_invite` payload (the gateway enqueues the iMIP); `notMeeting`/BZ001 guards. `reducers/calendar_itip.sql`.
- **`calendar_send_invite()`** — generate iMIP email payload for attendees (skips resources, organizer).
- **`calendar_process_itip_reply()`** — process incoming iTIP REPLY from SMTP iMIP delivery path.
- **`calendar_process_itip_cancel()`** — process iTIP CANCEL. The iMIP-path sweep is bounded by organizer_email AND the authenticated signer's tenant domain (`p_signer_domain`, round-4 binding: one tenant's trust evidence cannot cancel another tenant's copies); NULL organizer or signer domain raises BZ002.
All iTIP/iMIP in `reducers/calendar_itip.sql`.

### CalendarEvent/set CREATE side-effect finalizers (`reducers/calendar_finalize_create_*.sql`)

The `CalendarEvent/set` **create** path used to be the one place the Go gateway re-derived calendar decisions (who to invite, which room to book) instead of calling a reducer. Those decisions now live behind two reducers; the gateway is left with byte-serialization + egress only (`serializeAndEnqueueInvite`: BuildIMip → blob → `outbound_queue`). Create now mirrors its sibling `CalendarEvent/sendUpdate`: reducer decides → payload → Go serializes. Both wired into `migrations/V001`'s reducer `\i` block (after `calendar_itip`); `reload-reducers.sh`'s glob loads them regardless (plpgsql late-binding makes the `account_scope`/`calendar_book_resource` deps order-safe).

- **`calendar_finalize_create_invites(p_mailbox_id, p_created_event_ids BIGINT[], p_organizer_email, p_organizer_name)`** — the invite DECISION (recipient set + organizer + event fields, read from the **stored** rows, closing the old client-JSON re-parse drift). `RETURNS SETOF JSONB`, one serialize-shaped payload per owned, created event that has a non-organizer attendee. Does **NOT** gate on `is_meeting` (a created event is `is_meeting=FALSE` — `jmap_calendar_event_set_create` never sets it — so a meeting-gate would suppress every create invite; that gate is the sendUpdate path's, via `calendar_send_invite`). Organizer from the params (stored `organizer_email` is NULL on a normal create). start/end Z-normalized; ALL stored attendees emitted in id order (organizer + resource rows included; the organizer is excluded only from the gateway's recipient envelope). **The create-path attendee payload carries each attendee's STORED participation status** under the canonical JMAP keys `participationStatus`/`expectReply` — the one wire shape the JSON-tagged `caldav.Attendee` reads (`internal/caldav/ical.go`), shared with `calendar_send_invite`. A fresh invitee's iMIP ATTENDEE line therefore gets `PARTSTAT=NEEDS-ACTION;RSVP=TRUE` (RFC 5546 §3.2.2; the create reducer's stored default per `jmap_calendar.sql:165-166`); the organizer row carries its own stored status verbatim. This **reverts the wave-6 byte-preservation blanking** (which emitted `status=''`/`rsvp=false` to match HEAD's tag-less `caldav.Attendee` unmarshal that silently dropped the JMAP keys). The same struct tag fixes `calendar_send_invite` (sendUpdate) for free — it had always emitted those keys but the tag-less struct never read them (a latent defect); both callers now emit `PARTSTAT`/`RSVP` (one canonical wire shape, two callers). RFC-5546-conformance-proven by `internal/jmap/handler_calendar_invite_byteproof_test.go` (external oracle: a fresh-invitee REQUEST MUST carry `PARTSTAT=NEEDS-ACTION;RSVP=TRUE`; the bytes differ from the old non-conformant path; a regression-to-blank fires). `reducers/calendar_finalize_create_invites.sql`. pgTAP `tests/calendar_finalize_create_invites.pg`.
- **`calendar_finalize_create_bookings(p_mailbox_id, p_created_event_ids BIGINT[])`** — the booking DECISION: resolve `role='resource'` attendees by email → room/equipment calendar (the N+1 lookup, now inside the DB) and call `calendar_book_resource` per resource. `RETURNS JSONB` keyed by **event id** → `{roomEmail: outcome}` (the gateway re-keys to the client create-keys for the unchanged `resourceBookings` response). **ADR-003:** the booker (`p_booked_by`) is the caller's **users.id** via `account_scope(p_mailbox_id)`, NOT the mailbox id — the one place the move could re-introduce the user/mailbox confusion; divergent-id pgTAP is the guard. Foreign events are a no-op. `reducers/calendar_finalize_create_bookings.sql`. pgTAP `tests/calendar_finalize_create_bookings.pg`.

### JMAP Calendar — A3 sharing, shared reads, occurrence edit (`reducers/calendar_sharing.sql`, `reducers/calendar_recurrence.sql`)

- **`jmap_calendar_get_shared(p_viewer_id, p_owner_email)` / `jmap_calendar_event_get_shared(p_viewer_id, p_owner_email, p_after, p_before)`** — the ACL-aware shared READ path. The viewer is always the authenticated `user.UserID` (never a body-supplied id; the gateway's `parseAccountID` same-mailbox guard is untouched). Returns only calendars/events the viewer holds a `calendar_acls` grant on, resolved by owner email. **Redaction contract (SECURITY):** the event detail path (`jmap_calendar_event_get_shared`) is the ONLY reducer that returns event detail to a non-owner, so it is the sole redaction seam. It redacts `title`→'Busy' + strips `location`/`description`/`recurrenceRule` (exposing only the time block) when EITHER the grant is `freebusy` OR the event's `classification <> 'PUBLIC'` (a PRIVATE/CONFIDENTIAL event; V082) — so a `read`+ viewer never sees a private event's detail. Any NEW non-owner read path MUST redact the same way. Both STABLE/read-only (no state bump).
- **`jmap_calendar_share_get(p_mailbox_id, p_calendar_id)` / `jmap_calendar_share_set(p_mailbox_id, p_calendar_id, p_grants, p_revokes)`** — share CRUD on a calendar the account owns (or holds an `admin` grant on). Levels ∈ {freebusy,read,write,admin}; `share_set` upserts grants / deletes revokes, maintains `calendars.is_shared`, bumps state + pushes. `BZ001` for forbidden callers / unknown calendar.
- **`jmap_calendar_event_set_occurrence`** edits a real occurrence or rejects it with `BZ123`. The [V019 actor wrapper](#shared-scheduling-v019) admits shared writers for `this`. All other cross-account edits fail with `BZ001`. The first override inherits the master and attendee roster, subsequent patches preserve unchanged override fields. Only a changed instance with recipients produces a REQUEST or CANCEL, with a UTC recurrence ID. The owner can split `following` with UNTIL and move tail exceptions, or patch the entire `series`. With `excluded:true` the former truncates the tail and the latter removes the master and siblings. `jmap_calendar_event_get` emits the master's real RFC 8984 `recurrenceOverrides` map (one entry per override, diffed against the master; `{"excluded":true}` per pure EXDATE) and the override row's own `recurrenceId` — no bogus placeholder. `caldav_changes` (RFC 6578) dedups a `changed` entry by uid so one occurrence edit (which bumps both the master row and its override sibling in one transaction) surfaces as ONE delta entry keyed to the master's live etag, and a uid with any live representation is never reported `removed` even if one of its rows was destroyed in the window. CalDAV read/write: see `server/AGENTS.md` → CalDAV resource model. For [inbound iTIP](#rust-smtp-imip-transactions-526), a RECURRENCE-ID `REQUEST`/`CANCEL` applies to the recipient's local master via this same `'this'` path instead of the whole-series dedup/cancel.

### Calendar free/busy & resource booking

- **`expand_recurrence()` / `expand_recurrence_bysetpos()`** — RFC 5545 recurrence expansion (DAILY/WEEKLY/MONTHLY/YEARLY, BYDAY, BYMONTHDAY, BYSETPOS, BYWEEKNO, EXDATE, RDATE). `reducers/calendar_freebusy.sql`.
- **Helper functions** — `day_of_week_num`, `positional_week`, `nth_day_of_week_in_month`, `day_in_byday`, `nth_month_day`, `is_excluded`, `is_byweekno_match` (all IMMUTABLE).
- `calendar_free_busy(p_mailbox_id, …)` returns recurring and single busy intervals for the requested target mailboxes. Sharing defaults gate the caller’s visibility. `calendar_find_free_slots` passes the authenticated mailbox positionally.
- `calendar_free_busy_multi(p_mailbox_id, …)` serves `POST /api/calendar/free-busy` for personal and resource calendars. A missing caller mailbox raises `BZ001`. The batch test covers divergent mailbox and user IDs.
- `calendar_check_conflict` detects actual occurrences on owned or resource calendars. Cancelled instances and the specified event are excluded.
- [`calendar_find_free_slots`](#scheduling-windows) ranks known candidates by conflict count and score. Unknown coverage returns no suggestions.
- `calendar_book_resource` requires ownership of the source event. Room policy determines confirmation, tentative booking or conflict. A detached event's UID includes its original UTC instant.
- **`jmap_calendar_resource_list(p_mailbox_id)`** — A3: bookable room/equipment calendars for the RoomFinder (`{id,name,email,resourceType,capacity,bookingPolicy}`); excludes personal calendars. STABLE, read-only.

#### Scheduling windows

`CalendarEvent/queryFreeSlots` passes target mailbox IDs in `userIds`.
With working hours exactly `00:00`–`24:00`, [the reducer](reducers/calendar_freebusy.sql)
treats the requested instants as one continuous window. A meeting may cross
database midnight and end exactly at the upper bound. A busy interval ending
at the candidate start bounds the free block without creating a conflict.
The block is measured in whole minutes, capped at the signed integer maximum.
Other working hours, including the default `09:00`–`17:00`, apply per day in
the database session time zone. The ranked array can include conflicts.
[V008](dbschema/V008__continuous_calendar_windows.sql) replaces this invoker in
place for an existing installation. Its signature, defaults and grants stay
independent of the directory reader.

[pgTAP](tests/calendar_find_free_slots.pg) covers working hours, time zones,
daylight saving transitions and interval boundaries. The [JMAP cases](../server/bins/setjoind/tests/jmap_family_369.rs)
check the same method over HTTP and WebSocket.

#### Shared scheduling V019

[The A04 migration](dbschema/V019__a04_shared_calendar_imip_dst.sql) takes
the operator lock and requires the V001 through V018 ledger with a lock
timeout capped at five seconds. Upgrades require direct `setjoin_owner`.
A direct bootstrap administrator must own the unrestricted, empty users and
mailboxes tables. The transaction checks isolated runtime roles, function
ownership, settings and grants, retired overloads and the removal of worker
schema creation rights before recording V019. It installs functions only.

The [mailbox](reducers/calendar_freebusy.sql) and [calendar](reducers/calendar_freebusy_multi.sql)
readers keep request order. A missing or ineligible target and a denied personal
calendar produce exactly `{"state":"unknown","intervals":null}`. Require
enabled, entitled primary callers with lifecycle access. Hidden owners can
read themselves. Primary availability is organization-wide with
`sharing.defaults` off and follows effective grants with it on. A named
secondary calendar requires its own grant. Room and equipment calendars
remain bookable. Indeterminate conflict checks return SQL NULL and block
booking. Shared reads mask private and confidential details and withhold
partial lists on timing errors.

[Single-occurrence edits](reducers/calendar_recurrence.sql) lock the owner
calendar, the explicit write or admin grant for a shared actor, and the
series. Changes advance the greatest applicable revision. A cancellation
removes the override, adds EXDATE and records the original instant and
sequence in the owner mailbox audit log. The master sequence and siblings
stay independent. A newer authenticated REQUEST may reopen a cancelled
instant only with retained cancellation evidence. An imported EXDATE or
expired evidence keeps the instant excluded. Unchanged edits have no effects.
Share batches apply other targets before changing the caller's own grant.
For the same resolved user the last valid grant wins and a revoke takes
precedence. Share reductions emit revocation before the grant changes.
JMAP create, replacement and update reject invalid named zones with
`invalidArguments` before changing the event or deleting a replacement.
[Queue admission](reducers/calendar_enqueue_imip.sql) rechecks shared access
and locks each revision key. Using another mailbox's identity for a delegated
organizer or invitation sender requires explicit `send_as`. The deduplication column has no dedicated
index. Filter by the actor's indexed mailbox ID in the same probe.

[Shared scheduling](tests/calendar_shared_schedule.pg) and [SMTP](tests/rust_smtp_imip.pg)
cover delivery, replay, privacy and room conflicts. Native Outlook Classic
parity for A04-01, A04-02, A04-03 and A04-04 remains pending.

#### Verified calendar availability

[calendar_query_availability](reducers/calendar_query_availability.sql)
is a stable, worker-owned `SECURITY DEFINER` read with a fixed search path
and UTC clock calculations. Revoke public execution through the existing
ownership helper. The [personal JMAP method](../server/crates/domains/jmap/DOX.md#personal-calendar-availability)
uses the scoped app connection. Require both transaction-local identity
settings to match the first two arguments, then check mailbox scope,
primary ownership, member eligibility, lifecycle and Calendar entitlement.
A caller refusal is `BZ002`. Invalid arguments are `BZ040`.

Resolve self directly even when hidden from the directory. Resolve peers
only for callers with Contacts. Use the visible organization directory
across local domains, then the enabled primary personal mailbox, current
lifecycle, Calendar entitlement and personal calendars. With
`sharing.defaults` off, eligible peers follow existing organization-wide
free/busy visibility. With it on, require at least `freebusy` through
`calendar_effective_acl` on every read. Withheld, unmatched and unresolved
positions all produce the same `unknown` row. Never emit peer identifiers,
event details or an explanation specific to the target.

Use half-open intervals. Clip and merge overlapping or touching busy spans.
Tentative events block even when marked transparent. Cancelled events and
transparent confirmed events leave time free. Expand supported date-level
rules in the [event time zone](reducers/expand_recurrence_tz.sql), selecting
positions over complete local frequency periods. Legacy SQL NULL and empty zones use UTC. The first offset resolves
folds and the pre-transition offset resolves gaps. An invalid stored zone leaves coverage unknown. Match
exceptions by calendar, UID and exact original instant. Apply RDATE,
EXDATE and moved occurrences at their actual instants. A legacy
`recurrence_id` without a matching `recurrence_override`, an orphaned
exception or uncertain timing leaves that person’s page unknown.

Bound candidate rows and in-window occurrences to 4,096 each per person,
expansion to 36,600 local dates and merged busy spans to 256 per person.
Over-budget coverage is unknown. Never publish a partial busy list.
Rank only fully verified common openings at a 15-minute stride. Finish
the first window reaching 20 cumulative openings, then order checked
suggestions by score descending and start ascending and return at most 20.
The read books nothing and changes no calendar state.
[Isolated pgTAP](tests/calendar_query_availability.pg) exercises the app role,
scope settings, directory and sharing transitions, recurrence and limits.
[V009](dbschema/V009__calendar_availability.sql) installs the same reader
under the worker role. The direct owner grants schema creation only for
the ownership transfer and revokes it in the same transaction. The
[calendar upgrade tests](../server/bins/mailctl/tests/calendar_schedule_upgrade.py)
compare the catalog, exact bodies, stable routine IDs, grants and settings
at the V007 and V008 boundaries. They include a refused ledger write and
repeated application. No release action is part of this fixture.


### Self-service booking pages (feature #6; `reducers/booking_pages.sql`, `dbschema/V113__booking_pages.sql`)

`feature.booking_pages` DEFAULT OFF. Tables `booking_pages` (owner config) / `booking_requests` (booker state machine — `pending`→`confirmed`/`cancelled`/`expired`), both with the V080-shape per-mailbox FORCE-RLS backstop (`booking_requests` denormalizes `mailbox_id` from its parent page so it can carry the SAME simple policy, instead of a correlated-subquery policy). BZ codes: `BZ134` page not found/disabled/not owned · `BZ135` invalid date range / missing required answer / event-creation failure · `BZ136` slot no longer open (double-booking / confirm-time re-check) · `BZ137` verify/cancel token invalid/expired/already-used · `BZ138` allocated for a future explicit daily-cap-reached signal, **not raised in v1** (the cap is enforced by silently excluding that day's slots from `booking_slots`, not by an error).

- **Owner CRUD** (authed; `p_mailbox_id` = caller's primary mailbox, R1-R3 in every WHERE): `booking_page_upsert(p_mailbox_id, p_page)`, `booking_page_delete(p_mailbox_id, p_page_id)`, `booking_page_list(p_mailbox_id)`.
- **Public read** (unauthenticated; `p_slug` ONLY — no caller identity, the reducer IS the trust boundary): `booking_page_public_get(p_slug)` (metadata — owner display name only, no email/mailbox id) · `booking_slots(p_slug, p_from, p_to)` — computes open `{start,end}` slots through the EXISTING `calendar_busy_intervals` seam (busy-only, never event detail) intersected with the page's weekly `availability` windows, min-notice/max-advance bounds, and the per-day `max_per_day` cap; live (`pending`/`confirmed`) `booking_requests` count as busy too so a not-yet-verified hold blocks the slot.
- **Booking state machine** (unauthenticated; token-gated): `booking_create(p_slug, p_start, p_booker_email, p_booker_name, p_answers, p_verify_token_hash, p_ip)` — advisory-locks the page (`pg_advisory_xact_lock`), re-validates the slot is still open via `booking_slots` itself, inserts a `pending` row (24h verify window); the `booking_requests_live_slot_uq` partial unique index is the race-proof floor behind the advisory lock. `booking_confirm(p_verify_token_hash, p_cancel_token_hash)` — re-checks REAL free/busy at confirm time (not just at create time, since the owner may have accepted a conflicting invite in between), creates the event via `jmap_calendar_event_set_create`, stamps `is_meeting`/`organizer_*` (the create seam only sets those via `delegatedFrom`, which booking doesn't use), marks the verify token single-use (`used:` prefix), and returns an invite payload via `calendar_send_invite` plus `ownerEmail`/`pageTitle` (so the Go layer never needs an ad-hoc SQL query outside this reducer just to address the verification/notification emails). `booking_cancel(p_cancel_token_hash)` cancels the linked event + pushes via `notify_calendar_state`. `booking_expire_due()` sweeps stale `pending` rows past their verify window (ticked by `internal/booking.Sweeper` every 10 min).
- Tokens (verify + cancel) are 32 random bytes generated in Go (`internal/booking/email.go:newToken`), hashed SHA-256 hex before ever reaching a reducer argument — reducers only ever see/store the hash.
- Go: `internal/booking/` (`Handler` owner CRUD; `PublicHandler` — the FIRST unauthenticated public app surface, runs on the BYPASSRLS worker pool; `Sweeper`). See `mailserver/internal/AGENTS.md`'s `booking` row and `docs/adr/DES-007-public-booking-surface.md` for the full security posture.

### setjoin Drive P1 (spaces, sync, versioning; `dbschema/V114__drive_core.sql`, `reducers/drive_*.sql`)

`feature.drive`/`toggle.FeatureDrive` DEFAULT OFF (`feature.drive_compliance`, `drive.space_creation` DEFAULT ON, also seeded here). 12 tables: `drive_spaces` / `drive_space_members` / `drive_nodes` (folder/file tree) / `drive_files` / `drive_file_versions` / `drive_chunks` (content-addressed, ≤4 MiB) / `drive_version_chunks` (the manifest join) / `drive_upload_claims` / `drive_changes` (append-only journal) / `drive_watches` / `drive_chunk_gc_queue` / `drive_audit_log` (per-space HMAC-chained, V087 `audit_row_hash_v` primitives). Every table is ENABLE+FORCE RLS'd (native-RLS genre, INERT until the `setjoin_app` DSN flip — zero policies on a FORCE'd table is fail-closed-deny, not fail-open). BZ139–BZ145/BZ147/BZ148 (BZ146/BZ149/BZ150 reserved, see `reducers/README.md`).

- **R1/R2 recursion trap (the reason this migration isn't a straight copy of the spec's literal RLS predicate):** a membership-subquery policy referencing `drive_space_members` from inside `drive_space_members`'s OWN policy is infinite recursion under FORCE. V114 §B defines `drive_member_role(space_id, user_id)` / `drive_space_owner(space_id)` / `drive_has_admin_perm(user_id, perm)` as `STABLE SECURITY DEFINER`, owned by `setjoin_worker` (BYPASSRLS) where provisioned, `REVOKE EXECUTE FROM PUBLIC` + grants to the three runtime roles — every drive policy expresses membership through these, never a raw subquery.
- **G7 refcount / choke-point writes:** `drive_space_quota_charge(space_id, delta)` (atomic UPDATE — no read-then-write race, closes I-14) and `drive_chunks_extend_retention(scope, shas[], until)` (gxp `retain_until` high-water mark) are the same DEFINER-owned-by-`setjoin_worker` shape, for the same reason: an editor bumping `used_bytes`/`retain_until` has no direct UPDATE policy on `drive_spaces`/`drive_chunks`. The three `trg_drive_vc_refcount_*`/`trg_drive_chunk_zero_ref_fn` trigger functions get the identical ownership transfer (a DEFINER function NOT owned by `setjoin_worker` does NOT bypass FORCE post-flip — `setjoin_owner` is NOBYPASSRLS).
- **Worker-ownership applicator (arch-hardening C4, [V118__worker_ownership_applicator.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V118__worker_ownership_applicator.sql)):** `apply_worker_ownership(p_func regprocedure)` collapses the repeated inline footer above (`ALTER FUNCTION … OWNER TO setjoin_worker` + `REVOKE EXECUTE FROM PUBLIC` + `GRANT EXECUTE` to `setjoin_app`/`setjoin_owner`/`setjoin_worker`, each role-existence-guarded) into one call every DEFINER-under-FORCE-RLS drive reducer now makes at the end of its `CREATE OR REPLACE FUNCTION`. Lives in the schema layer (not `reducers/`) so it exists before any reducer that calls it loads. Generic/repo-wide name — only Drive's 12 call sites are wired so far (ponytail). pgTAP `sql/tests/worker_ownership.pg` guards that every DEFINER `drive_*` reducer is worker-owned (not just the ones caught by hand).
- **WORM-pending generated column (V118).** `drive_chunks.worm_pending` identifies a retained object whose applied deadline is absent or too early. A stricter mode invalidates weaker evidence under the chunk lock. The [Drive worker](../server/crates/worker-adapters/DOX.md#drive-object-lock) uses the partial pending index and resolves policy from the actual storage scope and content references.
- **Reducers** (one per file, `drive_` prefix; journaled changes use `drive_notify_change` — Drive's `jmap_*_state`-bump analog, no `jmap_*_state` column involved — and append audit rows via `drive_access_audit`): `drive_space_create`/`_set_classification`/`_set_policy`/`_set_quota`, `drive_member_grant`/`_revoke`, `drive_node_create`/`_rename`/`_move`/`_trash`/`_restore`/`_destroy`, `drive_chunk_register` (I-4 upload-claim proof; `drive_chunk_upload_require` locks the space classification, registration takes the shared per-chunk transaction advisory lock and invalidates a stale zero-ref GC queue verdict), `drive_file_put_version` (manifest + server-side quota/upload-limit enforcement + I-4 anti-oracle BZ144 + conflict-sibling branch, R9's `ON DELETE SET NULL` parent/conflict FKs so `drive_version_prune` can prune a chain-interior version), `drive_watch_set`/`_remove`, `drive_version_prune`, `drive_maintenance_sweep` (chunk GC + journal/claims pruning), `drive_changes_since` (JMAP-`/changes`-shaped read), `drive_policy_resolve` (§9.2 — `upload_max_bytes`/`upload_ext_deny`/`audit_reads` resolution, pulled into P1 because `put_version`/`node_create`/the content route all need it).
- **Triggers:** `trg_drive_space_no_downgrade` (I-2 — classification/retention/worm_mode can only ever increase, BZ142), the refcount pair above (I-6).
- **Capabilities** include a Drive access flag. `effective_capabilities` and the request gate both call `check_user_app_entitlement`.
- **Drive share approval.** When the space requires approval, `drive_member_grant` opens a `drive.share` request. `drive_share_approval_decide` applies approved membership. Both check pending retention under the tree lock. [Object Lock](#drive-version-checkouts) covers global and space-scoped content.
- **SoD:** `drive.view`/`drive.manage` are seeded but deliberately OUTSIDE the 等保 SoD class map in P1 (no `PermClasses`/`sod_exclusion_guard()` entry) — safe because `feature.drive` is OFF at GA of this phase; classify `drive.manage` as `"security"` (the V100 recipe) in the compliance phase.
- [Drive HTTP and workers](../server/crates/domains/drive/DOX.md) cover membership, version saves, content and notifications. Webmail owns the Drive client in `src/lib/components/drive/` and `src/routes/drive/`.
- Spec: `retired-docs:superpowers/specs/2026-07-09-drive-v1-spec.md`. Plan: `retired-docs:superpowers/plans/archive/2026-07-09-drive-P1-core.md`.

### Drive version checkouts

[GXP Object Lock](tests/drive_worm_global.pg) tracks each physical
`(scope_key,sha256)`. A retained global object takes the strongest mode
from its referencing GXP content versions and the latest of their deadlines,
the stored deadline and any finite prior acknowledgement. A compliance
reference can invalidate governance evidence even with a shorter term.
A Chat reference must match the attachment's message, channel, file and
specific version. Another revision of that file keeps independent evidence.
Policy changes lock referenced chunks in key order after locking the space
and recheck the retained state after a wait. An expired settled window
reopens only for a live extension. Ordinary global references and previews
alone never authorize Drive retention. Membership requests, approval and
exports block while the relevant locks remain pending.

[Restore after an upgrade](tests/drive_restore_scopes.pg) reserves the tree,
checks the ACL generation and validates a same-file downloadable manifest.
The source keeps each ordinal's scope. The canonical save checks destination
proof independently. Only an internal [effect transaction](../server/crates/domains/drive/DOX.md#sub-router-b-275)
can read and verify old objects, register missing destination claims, verify
the copied bytes and commit the restored ref. A failed proof during
preparation leaves no untrash or save. Explicit retries reuse the receipt.

[V023](dbschema/V023__drive_delete_protected_version.sql) adds delete protection
to existing FORCE RLS versions. Only non-guest space owners and active
`manager` members of ordinary spaces can change the tag, including release
after purge. File creation and `drive.manage` confer no tag authority.
Both the invoker and worker-owned write check the actor. The update repeats
authorization and commits audit and notification together. Guests, unauthorized
callers and inaccessible positive IDs receive BZ140. Missing targets for a
privileged caller receive BZ139. Visible Chat and Meet records reject both
tag operations with BZ175.

V1 has no separate Drive Legal Hold table. The tag, unexpired gxp WORM and
any active Chat hold independently prevent deletion. `chat_hold_active` covers
the space binding and every message channel referencing the file, including
cross-channel attachments. The tag writer requires an enabled owner or manager.
Organization-wide view access alone cannot distinguish bound and unknown IDs.

V023 orders transaction locks by custodian advisory key (L1), case hold row
(L2), channel advisory keys (L3), then channel rows where membership,
direct holds or Chat purge need them (L4). Chat purge reserves every
candidate, bound and referencing channel row in ascending ID order. Drive-only
cleanup uses only L3 for Chat. Drive takes tree keys (L5), ACL generations
and grants (L5.5), then entity rows (L6). Lease writers lock the grant
before the lease. Finish ACL invalidation and the space change sequence
before taking the per-space audit key. Non-key channel changes use FOR NO KEY UPDATE so audit
foreign keys can still take KEY SHARE. Reserve all IDs ascending within
each level before advancing. Membership
inserts take L1 and L3 before the channel FK. Only successful inserts extend
case coverage. Releases take the custodian key before locking the hold row
and reserve all covered channels before stamping release.

Single-space cleanup reads the binding, calls `drive_version_lock_holds`
before the tree lock, then rechecks the locked binding. A bound version or
chunk trigger fails closed without prior worker reservation. Batch cleanup
uses `drive_cleanup_lock_set` for L3, optional L4 and L5. The transaction-local
`app.drive_cleanup_reserved` records the transaction ID, spaces, bindings
and channels. `drive_cleanup_pin_spaces` verifies the reservation and held
advisory locks, then pins space bindings FOR SHARE. A changed binding raises
40001, requiring a fresh transaction. Maintenance includes expired access
invalidations and both trash tiers, including parents that become leaves
later. New spaces wait for the next tick. Chat drains reserve the candidate
channels and attachment spaces once across all passes, then recheck hold
and retention in a fresh READ COMMITTED statement. Dry-run preview also
supports repeatable-read transactions and takes no write locks.

Version saves, checkout, branch, folder, label and Office mutations reserve
the tree before taking row or audit locks. Protection changes lock the
space and version before appending to the audit chain. Chunk unlink takes
FOR SHARE on the version. A tag writer that waited for an unlink checks
the committed content size before accepting protection. Setting a tag on
nonempty content requires READ COMMITTED for this check. Preview replacement
and destruction lock the parent first and report 40001 on busy manifest rows.

The maintenance worker calls `drive_alarm_evaluate()` in a separate transaction
before `drive_maintenance_sweep()`. Global rules count hits across spaces and
select the busiest space, breaking ties by ID. The evaluator visits resolved
spaces in ID order. Cleanup reserves trees for trash, invalidations, expired
exports and space-scoped claims before locking generations and pinning spaces.
Regular upload claims are global per user and digest. Prune locks every
eligible version by ID before deleting any. The delete trigger locks the
parent before attempting manifest locks with NOWAIT.

The directory invalidation bridge uses
an AFTER INSERT transition table to reserve the sorted union of spaces across
all groups. Upstream row triggers can issue several INSERTs in one transaction.
Later invocations use nonblocking reservations and raise 40001 on contention.
Provisioning preserves the six cleanup function restrictions and the
worker-only chunk trigger function.

Partial tier-two cleanup returns false, retains manifests and mandatory FK
dependencies, and moves a deleted head to the newest protected version with
its size and content type. Only deleted logical bytes are credited. Drive
tracks chunk references separately from `public.blobs`. A shared chunk stays
live until the final reference drops and queues it for Drive GC. See
[protection tests](tests/drive_delete_protected_version.pg).

[V016](dbschema/V016__p03_drive_version_history.sql) delivers file history
and save receipts without new storage. The version list and history run with
invoker rights, bind the authenticated user, check live metadata access and
enforce the Chat history floor. A trashed file remains readable. A purged,
missing or inaccessible file raises BZ139. An accessible empty file returns
an empty list. Only `drive_node_actor_label` crosses identity RLS to resolve a
visible participant's display name. It repeats the file and audit gates,
including the space membership or admin requirement for audit events.
Audit states and space events require `view_audit`. Office receipts use the
same-file result version's author. Rejected receipts and change rows carry
no attribution. See [request-role tests](tests/rls_drive_p03.pg).

A fresh save returns `replayed: false`. A deduplicated save returns
`replayed: true` with the original version and the current main head.
An explicit restore base makes the same retry identifiable. Without a base
the restore reducer takes a fresh snapshot on every call. V013 Office
receipts report replay by provider operation key, so a new key can return
`false` even when Drive reuses a version.

[`drive_file_put_version`](reducers/drive_file_put_version.sql) checks the
actor's `modify_content` capability and serializes saves on the target ref.
Main uses `FOR UPDATE` on `drive_files`. A branch save takes `FOR NO KEY UPDATE`
on that branch, then `FOR KEY SHARE` on its file. This preserves the lock order
of `drive_branch_resolve` and lets a concurrent checkout check its branch
foreign key. Both save paths wait for `drive_file_lock` to finish acquiring,
renewing or escalating a checkout on the file before reading its mode.

The checkout lookup uses the existing SELECT policy in a fresh statement.
The UPDATE policy only sees the holder's own row. A live hard checkout held
by another editor on the same ref returns `BZ149` with `holderId` before
charging quota or consuming claims. The rejected save leaves the head,
versions, audit, journal and notifications unchanged. A soft checkout creates
an automatic branch even at the current head. The holder, an expired lock
and a lock on a different ref follow the usual base-version rules.

[V330](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V330__drive_version_checkout.sql) delivered per-ref checkout
enforcement. [V332](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V332__drive_conflict_retry.sql) records the
requested branch and whether the client omitted the base on each new
automatic branch. These values describe the original request and grant
no access. After checking live permissions and locks, a retry by the same
author for the same file, content, ref and base returns the original version
and branch without charging quota or recording another change. A client
can also supply the exact result branch and its parent. Older conflicts
have no recorded source. They retain the main-ref lookup by explicit
parent and never infer a named source from a shared fork point.

[Checkout](tests/drive_lock_enforce.pg) and [retry](tests/drive_branch_retry.pg)
tests cover both refs, distinct authors, quota and release. The mounted
[Drive tests](../server/crates/domains/drive/DOX.md#verification) also cover
a branch save waiting for a soft checkout to become hard.

### Drive node ACL and access governance (V184–V193)

This gated rail supersedes the Drive-v1 per-node-ACL deferral only for explicit
ACL-mode spaces. V311 retired the ACL read/write flags.
`feature.drive_access_governance` and `feature.drive_emergency_access` default
to OFF. The existing space role remains the root compatibility source under
canonical node access.

- V184–V188 create the grant/break/generation/invalidation/closure authority,
  canonical effective-access module, normalized directory-group principals,
  shadow/cutover evidence, epoch fencing, and mutation reducers. Stable user/group
  IDs are principals; email, UPN, DN, and display name are evidence only.
- V189 adds policy-governed access requests, approvals, bounded emergency access,
  and one-use leases. Approvers may narrow but never broaden the requested grant.
- V190 binds chunk upload/HEAD/version finalization to exact ACL generation and
  authorization. V191 migrates legacy role/folder-admin compatibility sources.
  V192 owns targeted opaque invalidation and managed-cache revocation. V193 seeds
  the ordinary-space owner root grant without widening Chat/Meet-bound spaces.
- `drive_effective_access.sql` and its projection helpers are the one read/list/
  mutation authority. `drive_tree_lock` plus per-space ACL epoch serialize tree and
  permission mutations; stale epochs fail atomically. Mutators append audit and
  invalidation evidence in the same transaction.
- Grant idempotency is unique per space and actor-bound at replay: a key owned by
  another authorized actor returns BZ254 rather than leaking a raw 23505. Revoke
  rechecks current `manage_acl` under the tree lock; only the original still-
  authorized revoker can replay the terminal row, without another epoch, audit,
  or invalidation write. Access-governance OFF is evaluated before node lookup and
  returns a target-independent anti-oracle result.
- ACL tables retain FORCE RLS and every SECURITY DEFINER helper is worker-owned,
  search-path pinned, PUBLIC-revoked, and runtime-role allowlisted. The RLS denial
  ledger and `worker_ownership.pg` are required gates.
- V187 shadow state, mismatch, and cutover evidence tables retain FORCE RLS.
  `tests/drive_acl_shadow_cutover.pg` seeds retained rows in the privileged test
  session and verifies non-admin denial as `setjoin_app`.
- V319 (#831) retires the seven Drive ACL shadow reducers. Under an exclusive
  table lock, a temporary validated CHECK scans all `drive_spaces` rows under
  FORCE RLS and aborts the migration if any remain in `shadow` mode. V319 removes
  the CHECK before dropping the exact signatures and recording the version in the
  same transaction. Replay verifies the signatures are still absent.
  `tests/retired_reducer_signatures.pg` pins their removal. The
  [operator runbook](../docs/guides/DRIVE_ACL_OPERATIONS.md#v319-upgrade-preflight)
  covers disposition of remaining shadow spaces before upgrade.

Primary tests are `drive_acl_foundation.pg`, `drive_acl_effective_access.pg`,
`drive_acl_mutation.pg`, `drive_acl_projection.pg`,
`drive_acl_security_regressions.pg`, `drive_acl_sync_revocation.pg`,
`drive_access_governance.pg`, and `directory_group_authority.pg`. The disposable
first-success and performance gates are `scripts/dev/drive-acl-smoke.sh` and
`scripts/dev/benchmark-drive-acl.sh`. Authority: ARCH-020 and
`retired-docs:superpowers/specs/2026-08-03-drive-node-acl-access-governance-design.md`.

### setjoin Meet B1 + B2 + B3 (WebRTC conferencing on a LiveKit SFU sidecar + host-initiated recording→Drive + breakouts/polls/Q&A/captions/whiteboard QoL; `dbschema/V125__meet_core.sql`, `dbschema/V129__meet_recording.sql`, `dbschema/V130__meet_qol.sql`, `reducers/meeting_*.sql`, `reducers/notify_meet_state.sql`)

`feature.meet`/`toggle.FeatureMeet` DEFAULT OFF (V125), `meet.guest_access` DEFAULT ON (org-level guest-lobby kill switch); `feature.meet_recording`/`toggle.FeatureMeetRecording` DEFAULT OFF (V129, B2); `feature.meet_breakouts`/`toggle.FeatureMeetBreakouts` + `feature.meet_captions`/`toggle.FeatureMeetCaptions` DEFAULT OFF (V130, B3 — see the D11-genre toggle posture in `mailserver/internal/meet/AGENTS.md`). 3 B1 tables — `meetings` / `meeting_participants` / `meeting_join_requests`, FORCE-RLS via the `SECURITY DEFINER` `meeting_member_role(meeting_id,user_id)` scope helper (the ARCH-018 recursion-dodge recipe, `pg_catalog, public` `search_path` pin; live definition in `reducers/meeting_scope_helper.sql` since arch #A6 — V133 remains only the historical first-CREATE record; dormant — app-level checks inside each reducer are PRIMARY, ARCH-006) — plus B2's `meeting_recordings` (FORCE-RLS, attendee-scoped SELECT via the sibling `meeting_attendee_role` helper — ARCH-018 row 6, filters `banned_at` not `left_at`, deliberately the inverse of `meeting_member_role`'s row 5 — writes host/cohost-attendee-only since V134, see the W4 bullet below) and `drive_spaces.meeting_id` (nullable UNIQUE FK, the chat-bound-space shape generalized to a second binding kind). Full Go/webmail/authority-model detail lives in `mailserver/internal/meet/AGENTS.md` (this section covers only the reducer/schema layer).

**B3 QoL schema (V130, Task 1 of `retired-docs:superpowers/plans/archive/2026-07-15-meet-B3-qol.md`):** `meeting_breakouts` (FORCE-RLS via `meeting_member_role`, fifth use — a live-meeting surface only, no post-end read exists so `meeting_attendee_role` is deliberately not used; host/cohost INSERT/UPDATE policies since V134, see the W4 bullet below) — `id`/`meeting_id`/`idx`/`title` (nullable — NULL means client-rendered i18n default, design D5; only host-supplied names are ever stored)/`room_name` (its own `uuid`, D1)/`state` (`open`/`closed`)/`closed_at`; `meeting_breakouts_open_idx` is a PARTIAL unique index on `(meeting_id, idx) WHERE state='open'` (F3 — closed rows keep their idx without blocking a later reopen). `meeting_participants.breakout_id` (nullable FK → `meeting_breakouts.id` ON DELETE SET NULL — a destroyed breakout row can never strand an assignment; NULL = main room). `chat_messages_msg_type_check` widened to add `'question'` (the V125 `'call'` precedent) — Q&A rides chat messages; the client-facing route allowlist (`internal/chat/messages.go`) still excludes it until Task 3. BZ201 (`ClassUnprocessable` → 422) is the breakout anti-oracle lump — registered in `reducererr.codeClass`/`contract_test.go` here (Task 1), first raised by Task 2's `meeting_breakout.sql`.

**B3 breakout reducers (Task 2, new file `reducers/meeting_breakout.sql` + extensions to three existing files):** `raise_breakout_invalid()` is the ONE BZ201 raise site (F13 — every failure across open/assign/join shares byte-identical message+HINT, a mechanized anti-oracle, not an asserted-by-hand convention) called by `meeting_breakout_open(p_user_id,p_meeting_id,p_count,p_titles DEFAULT NULL,p_auto_assign DEFAULT false) RETURNS jsonb` / `meeting_breakout_assign(p_user_id,p_meeting_id,p_target_user_id,p_breakout_id) RETURNS text` (the target's CURRENT — pre-move — room name; the target SELECT requires `left_at IS NULL`, E6a) / `meeting_breakout_join(p_user_id,p_meeting_id,p_breakout_id DEFAULT NULL) RETURNS jsonb` (the `meeting_join.sql` grant shape; a member only ever joins their OWN assignment, host/cohost roam; child grants hard-`false` `recordingActive`, DN4). `meeting_breakout_close(p_user_id,p_meeting_id) RETURNS jsonb` closes every open row (idempotent, `'[]'` when none open) but never raises BZ201. **E5 (binding):** open/assign/close take [the activity lock](DOX.md#meet-reconciliation) before `SELECT … FROM meetings WHERE id=p_meeting_id FOR UPDATE` — the B2 `FOR UPDATE`-serialization genre, applied here to close both the partial-unique-index open-race (loser gets BZ201, never a raw 23505) and the close-all ∥ assign hole. Three existing reducers extended: `meeting_join.sql` gains the **D10** redirect (an assigned member's grant names their OPEN breakout, never a main-room bypass); `meeting_control.sql`'s `meeting_kick` returns the target's CURRENT room (**F1**), clears `breakout_id`, and (**D13**) deletes the target's bridged `chat_channel_members` row; `meeting_end` gains a same-txn close-every-open-breakout arm. `meeting_participant_event.sql` resolves the parent or child room and rechecks the binding after locking; `participant_left` stamps `left_at` only from the room the participant is CURRENTLY assigned to (both webhook orderings pgTAP-pinned); a child `room_finished` is the **D12 accept-as-close** arm (closes THAT row only, never the meeting). pgTAP: `sql/tests/meet_breakouts.pg` (78 assertions). Full narrative + Go/webmail follow-on: `mailserver/internal/meet/AGENTS.md`.

**B3 Task 7 step 0 (`meeting_read.sql`'s `meeting_get`, no schema/migration change — reducer-only): three new envelope keys for BreakoutsPanel.** `breakoutsEnabled` is the `recordingEnabled` toggle-read genre (`feature.meet_breakouts`). `breakouts` is ALWAYS present (anti-oracle, the `pendingJoinRequests` shape) — populated with every OPEN row `{breakoutId, idx, title}` (`title` NULL for a client-rendered default, D5) for ANY participant (`meeting_member_role(...) IS NOT NULL`), `'[]'` for a non-participant. Each row's `assignees` key (`{identity, displayName}[]`, resolved via the `attendance[]` COALESCE-name pattern) is merged in via `jsonb ||` ONLY when the caller is host/cohost — `'{}'::jsonb || X` is a no-op, so a plain member's row is missing the key entirely, not carrying an empty array (a stricter anti-oracle than most: a member can't even learn the KEY exists). `myBreakoutId` is the caller's own `meeting_participants.breakout_id` (`identity = 'u:' || p_user_id` lookup) — null when unassigned, non-participant, or a roaming host/cohost (D7). `sql/tests/meet_read.pg` grew 34→52 assertions pinning all three (member-sees-rows-without-assignees / host-sees-assignees / non-participant-gets-empty-and-null). Full Go/webmail follow-on (BreakoutsPanel, the move/auto-return choreography): `mailserver/internal/meet/AGENTS.md` + `webmail/AGENTS.md`'s Meet section.

[Caption controls](reducers/meeting_control.sql) require a live host or cohost (BZ186) and refuse an ended meeting (BZ190). Repeating the requested state returns NULL without a push. Starting sets `captionsOn=true` and `captionsSince=clock_timestamp()` together, sends `captions_state` and returns a `cc:{meetingId}` grant. The bot can subscribe and send data. Its visible LiveKit identity lets clients verify the sender and omit it from their roster. Stopping clears only `captionsOn`. Both admitted lobby responses include `captionsOn` and `ccIdentity`. Captions can coexist with recording. See [reconciliation](DOX.md#meet-reconciliation) for generation checks and [pgTAP](tests/meet_captions.pg) for grant and notification assertions.

**MEET plan M2 (V265 [V265__meet_presentation.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V265__meet_presentation.sql) + new file `reducers/meeting_presentation.sql` — the reducer-owned presentation session):** §A `meeting_presentations` (the durable M0 checkpoint field set: pinned `drive_node_id`/`drive_version_id`/`source_sha256` [DERIVED from `drive_file_versions.content_sha256`, never request-owned — R2], `manifest_digest`/`manifest_generation`, the frozen `status` CHECK matching lifecycle.go's state machine, `presenter_participant_id`/`presenter_generation`, `page_index`/`checkpoint_seq`, the RESERVED `annotation_snapshot_ref`/`recording_capture_mode` [NULL until M4], initiator/last-actor/reducer_state_version) with the one-LIVE-session-per-meeting partial unique index; §B FORCE RLS participant-scoped via `meeting_member_role` (SELECT), INSERT = `initiated_by` pinned + host/cohost, UPDATE = current-participant backstop (the V134 role-ladder posture — verb authority stays in the reducer); §C `meeting_presentation_events` (the versioned fact rail: per-session monotonic `checkpoint_seq` under a UNIQUE index, `presenter_generation`, the CLOSED kind CHECK that deliberately EXCLUDES every `annotation.*` kind — durable annotation commits have no home until M4 admission, belt behind the reducer's BZ277); §D `feature.meet_document_presentation` seeded OFF. Reducers (the multi-function precedent): `meeting_presentation_live` (the `meeting_recording_active`-genre DEFINER envelope predicate), `meeting_presentation_prepare` (host/cohost + Drive `preview` capability via `drive_runtime_has_node_capability` — capability authority stays Drive's; page-only grants never re-derive it), `_ready` (host/cohost, PREPARING→READY), `_start` (presenter under the generation fence, READY→ACTIVE), `_page` (presenter + generation + checkpoint-SEQ fences, ACTIVE only, index in [0,500)), `_presenter` (grant = presenter-under-fence or host/cohost; takeover = host/cohost with NO generation fence — superseding a stale presenter is its purpose; target must be a live participant row; every grant bumps `presenter_generation`), `_source_switch` (presenter + both fences + a live `preview` right on the NEW node; different version required; `manifest_generation` bumps, page resets), `_degrade`/`_recover` (ACTIVE→DEGRADED→ACTIVE, the frozen table's only DEGRADED edges), `_end` (ACTIVE→ENDED presenter-or-authority; PREPARING/READY→CANCELLED host/cohost; DEGRADED refuses), `_revoke` (host/cohost; ACTIVE→REVOKED, PREPARING/READY→FAILED), `meeting_presentation_annotation_commit` (BZ277 — the M4 reservation; SUPERSEDED by the V267 admission below), `_checkpoint` (the `meeting_attendee_role`-scoped authorized read the client's coalesced refresh converges on; non-attendee/unknown = the indistinguishable BZ272). Every mutation commits state bump + exactly one durable event + the `presentation_state` push fact in ONE transaction; every verb is fenced participant → verb-specific authority → lifecycle (per-verb source-state checks mirroring `presentation.CanTransition`) → generation/sequence (BZ272–BZ277 registered in `reducererr.codeClass` + `meet/errors.go` bzSlug + `docs/reducer-error-codes.md`). Two sibling extensions: `meeting_control.sql`'s `meeting_end` cancels a live session in the SAME txn (the B2 law-1 recording-flip genre, pushed before the left_at mass-stamp); `meeting_read.sql`'s `meeting_get` gains `presentationEnabled` (flag-pair read genre) + `presentation` (the participant-scoped live-session summary, NULL anti-oracle for non-participants). pgTAP: `tests/meet_presentation.pg` (89 — the full arc, every refusal arm, resurrection, the V267-admitted CHECK belt, projection keys, meeting_end cancel) and `tests/meet_presentation_rls.pg` (16 — the participant-scoped FORCE-RLS denial/allow pair as `setjoin_app`, COVERED in both RLS allowlists). Go surface: `internal/meet/presentation.go` (thin routes; new-intent verbs flag-gated, end/revoke/checkpoint drain unconditionally per DisableDrain) + `internal/meet/presentation_test.go`; client seam `webmail/src/lib/meet/presentationCheckpoint.ts`.

**MEET plan M4 slice 1 (V266 [V266__meet_semantic_recording.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V266__meet_semantic_recording.sql) + new file `reducers/meeting_semantic_recording.sql` — semantic event capture and replay, CONTRACT/DRAIN slice: no routes, no flag change, `feature.meet_semantic_recording` stays DEFAULT OFF in V264):** §A `meeting_semantic_recordings` (the `.sjrec` logical package row: capture_mode, `rec_state` active/stopped/failed, `package_state` = lifecycle.go's PackageState vocabulary, the version-pinned capture profile `profile_class`/producer/container/codec/evidence — an unqualified capture records the HONEST `evidence_pending` class as a fact, never a claimed audio path [acquisition.go gates admission fail-closed], `local_only` truthfulness, manifest/timeline digests, `deletion_generation` + `holds` fencing) with the one-live-recording partial unique index; §B `meeting_semantic_segments` (the segment binding contract's durable twin: per-recording seq from 1, state CHECK making a `verified` row IMPOSSIBLE without digest+size+actual MIME/codec/container+acknowledgement [MR-01: no unsupported complete-record claim], interrupt_reason mandatory on interrupted/failed, plus the `meeting_semantic_segments_no_overlap` trigger belt refusing overlapping VERIFIED segments with BZ279 even for a reducer-bypassing writer — duplicate media fails closed at both layers); §C `meeting_semantic_children` (the expected child set the delete sweep releases one receipt at a time); §D `meeting_semantic_exports` (idempotent receipts keyed UNIQUE `(recording_id, generation)`: retries re-enter the SAME receipt; a ready receipt is immutable — the no-duplicate-Drive-version root); §E FORCE RLS on all four via `meeting_member_role` one hop through the recording row. Reducers: USER plane `meeting_semantic_recording_start` (host/cohost [BZ186], live [BZ190/BZ200], the BZ199 guest arm verbatim, SINGLE-PRIMARY-MODE via the shared `meeting_recording_active` predicate [now extended to count live semantic rows — one recording truth for banner, guest-admit arm 2, and B2 start's BZ200 arm], BZ278 otherwise; profile-shape BZ276, with the wave-1 B4 row-32 amendment: a qualified profile's `evidenceRef` must be digest-bearing `<path>#sha256=<64 hex>` [plain-string pins refused — `profileEvidenceDigest`]), `_stop`, `meeting_semantic_package_mark_delete` (ACTIVE→DELETE_PENDING only, stops first, bumps deletion generation, seeds capture-born children), `_hold` (hold classifies a pending-delete package HELD_COMPLETE [zero released required children] or HELD_PARTIAL — ineligible for restore in V1), `_restore` (HELD_COMPLETE only + every required child still protected + generation bump canceling stale receipts), `meeting_semantic_export_request` (stopped + ACTIVE package + ≥1 verified segment [BZ281 otherwise — a pages-only package exports nothing], mints generation N+1); WORKER plane (SECURITY DEFINER + `apply_worker_ownership`, the `meeting_recording_event` genre): `meeting_semantic_segment_ingest` (truthful capture: idempotent exact replay, conflicting replay BZ279, verified requires full proof, overlap refused at the reducer AND the trigger), `_child_release` (receipt ledger checked BEFORE the state refusal: alreadyReleased replay, heldBeforeRelease fence, stale deletion generation BZ280), `_package_finalize` (false-no-op until the expected set is exhausted with zero holds — never raises for the ordinary not-done case), `_export_claim` (durable attempts, 10-minute stale-lease re-claim, exhaustion reported), `_export_complete` (composing→ready commits output identity ONCE; exact failed/ready replays are no-ops; conflicting completions BZ278); `meeting_semantic_package_read` (the `meeting_attendee_role`-scoped projection — package verbs use the HISTORICAL attendee floor `_meeting_semantic_require_authority` because delete/hold/restore/export are post-end verbs by nature and meeting_end mass-stamps left_at). BZ278–BZ281 registered in `reducererr.codeClass` + `meet/errors.go` bzSlug. Two sibling extensions: `meeting_recording.sql`'s `meeting_recording_active` now UNIONs live semantic rows (the M4 "all modes extend the same recording-active predicate" invariant); `meeting_control.sql`'s `meeting_end` flips live semantic rows stopped in the SAME txn (the recording arm's shape, pushed before the left_at mass-stamp). Go drain legs: `internal/meet/worker_semantic.go` (`sweepSemanticPackages` — releases via the owning reducer, NEVER direct writes; `drainSemanticExports` — the bounded composition queue whose `ExportComposer` seam is deliberately UNIMPLEMENTED in slice 1: the audio path is evidence-gated [plan M4 bullet 1: current B2 RoomComposite MP4 does not prove an audio-only/WebM path], so a nil composer completes receipts `exportCompositionFailed` with the semantic source retained; the legs share the B2 D11 drain posture — pool-only, never flag-gated). pgTAP: `tests/meet_semantic_recording.pg` (113 — slice 1's arcs plus §6's annotation-member seed + replay read) and `tests/meet_semantic_recording_rls.pg` (20, COVERED in both RLS allowlists). Contract types: `internal/meet/presentation/{sjrec,timeline,segment,acquisition,indexing,export,replay}.go` + `presentation_m4_test.go`; client mirror `webmail/src/lib/meet/semanticReplay.ts` + `SemanticReplayPanel.svelte`.

**MEET plan M4 completion gates (V267 [V267__meet_annotation_admission.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V267__meet_annotation_admission.sql) + edits to `reducers/meeting_presentation.sql`/`reducers/meeting_semantic_recording.sql` — the durable annotation admission + the semantic read routes):** §A `meeting_presentation_annotations` — the durable snapshot ledger: the EXACT serialized snapshot bytes bound to (presentation, checkpoint seq UNIQUE, presenter generation), the `.sjrec` StableRef path (`annotations/p<id>-s<seq>.json`) REDUCER-derived (never request-owned), and the in-database content-identity CHECK (sha256 + byte_size derived from the stored bytes via `sha256(convert_to(...))` — a row cannot claim a digest its bytes do not hash to); content bounded at the stored-object 16 KiB limit (larger snapshots have NO admitted home — they need the separately designed reference-storage contract, never fragmentation); §B FORCE RLS: the read backstop scopes through `meeting_attendee_role` (retained material — the post-end gate, the meeting_recordings posture) with participant-scoped write backstops; §C widens the V265 events kind CHECK to admit exactly `annotation.committed`/`annotation.cleared` — a COMMITTED annotation is admitted, unknown annotation kinds still have no durable home (BZ277 narrowed from always-refused to ADMITTED-PATH semantics; the guard gained one writer, it was not removed; no code renumbering — same code/slug/`forbidden` class in `reducererr.codeClass`, `meet/errors.go`, `docs/reducer-error-codes.md`). Reducer changes: `meeting_presentation_annotation_commit` becomes the ONE admitting writer (the four-axis fence in the file's order — BZ272 → BZ273 presenter-scope [the plan's security table has no attendee durable verb; M3 attendee ink stays ephemeral] → BZ274 generation+sequence → BZ275 ACTIVE-only — then the admitted-shape gate: a well-formed snapshot whose digest+size are re-derived in-database, or a clear; commit is atomic ledger row + `annotation_snapshot_ref` + durable event [payload = the bounded reference triple] + state bump + push fact, returning the fact with an `annotation` rider); NEW `meeting_presentation_annotation_read` (the authorized bounded reference/read path — HISTORICAL attendee gate, truthful `snapshot: null` when none); `_checkpoint` gains `annotationSnapshotRef`. `meeting_semantic_package_mark_delete` extends THIS seed with the `annotations/<snapshot>.json` child (optional, `embedded`) when committed annotation facts exist inside the recording window — never a second sweep; NEW `meeting_semantic_replay_read` = `meeting_semantic_package_read` COMPOSED with the presentation version links (never hidden; the session's own status, never a fabricated child-state claim), the committed annotation references (identity included, bytes ride the bounded read), the wall/media-aligned fact rail (`mediaMs` against the earliest verified segment's wall start; −1 ⇒ fact rail — nothing invents an alignment), and captions as an EXPLICITLY empty list until their binding producer lands. Contract layer: `internal/meet/presentation/annotation.go` (the closed annotation payload + ref grammar + bounds; `envelope.go` flips `DurableCommittable` for the kinds and validates their payloads in BOTH directions; the envelope NEVER carries snapshot bytes — the 14000-byte wire bound holds by construction; `timeline.go` admits `annotation.*` ONLY as committed-binding records at writer and parser). Go routes: `internal/meet/annotation.go` (`POST …/annotation` new-intent flag-gated — sha256+size derived from the exact received bytes; `GET …/annotation` committed read, not flag-gated) + `internal/meet/semantic.go` (`GET …/semantic/{rid}/package` and `…/replay` — committed reads, never flag-gated; HISTORICAL-attendee scoped, stranger = indistinguishable BZ278). Webmail: `presentation.ts` admission flip + two-direction annotation payload validation (wire-byte semantics kept), `annotationSnapshots.ts` (canonical serialization + derived sha256 + byte bound), standalone `presentationApi.ts` transports, `semanticReplay.ts` feed riders + deterministic `replayFactRail`, panel sections + i18n en/de/zh. pgTAP: `tests/meet_annotation_admission.pg` (33), `tests/meet_annotation_rls.pg` (11, COVERED in both RLS allowlists), `tests/meet_presentation.pg` §8 (89 — the admitted CHECK widening), `tests/meet_semantic_recording.pg` §6 (111 — the annotations seed + replay read).

**MEET plan M5 slice 2 (V268 [V268__meet_local_capture.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V268__meet_local_capture.sql) + new file `reducers/meeting_local_capture.sql` + an M5 arm in `meeting_control.sql`'s `meeting_end` — the Electron local-first capture lease + truthful local-package registration; `feature.meet_local_recording` stays DEFAULT OFF in V264, every route 404s while OFF):** §A `meeting_local_capture_leases` — ONE live lease per (meeting, device) (partial unique belt) plus one per recording, binding the live `local_registered` `meeting_semantic_recordings` row (reducer-commit-before-capture: the M4 start chain — BZ185/186/190/199/278 — commits the recording + banner BEFORE the lease exists), the version-pinned producer identity, the captured surfaces, and the client-proposed heartbeat cadence server-clamped 5..60 s with TTL = 3 × cadence (the server tightens, never loosens the local stall stop); lifecycle `live → stopped (user_stop|revoked|meeting_ended|device_stopped|recording_ended) | expired`, a terminal lease names WHY and WHEN. §B adds the local-registration receipt columns to `meeting_semantic_recordings` (`local_descriptor_digest` sha256-CHECKed + `registered_at`, CHECK-refused on non-local capture modes). §C FORCE RLS via the V266 §E posture (COVERED in both RLS allowlists). Reducers: USER plane `meeting_local_capture_lease_acquire` (idempotent REATTACH for the same (meeting, device) whose recording still lives — crash recovery, never a twin; fresh generation after a stop so stale heartbeats fail closed), `_lease_heartbeat` (monotonic seq — exact replay refreshes as the lost-response retry, regression BZ283; stale generation BZ282; foreign caller = indistinguishable BZ282; the final `stopped` frame and the lazy expiry arm answer the typed stop FACT, never a refreshed deadline), `_lease_stop` (owner-or-host floor; lease + recording stop in the SAME txn — the lease and the banner truth can never disagree), `meeting_local_capture_register` (post-stop by nature: HISTORICAL attendee floor with anti-oracle authority BEFORE descriptor shape; every descriptor segment binds through the EXISTING `meeting_semantic_segment_ingest` — same truthful-promotion rules, same BZ279 duplicate-media belt, same idempotent (recording, seq) re-entry, never a second segment writer; the receipt lands on the local_only row and a conflicting re-registration is BZ284 — settled history never rewrites); WORKER plane `meeting_local_capture_lease_expire` (SECURITY DEFINER + `apply_worker_ownership`, bounded SKIP LOCKED drain; wired into the meet worker tick as `expireLocalCaptureLeases` (pool-only drain posture, never feature-gated — pool-only, drains what's committed; nightly-15 Astra P2 fix). `meeting_end`'s M5 arm flips live leases stopped `meeting_ended` in the SAME txn (the V266 arm's shape). Go routes (`internal/meet/localcapture.go`): `POST /meet/{id}/local/lease` + `/local/{rid}/{heartbeat,stop,register}`, all new-intent flag-gated; the registration route re-validates with the SAME rules as `presentation/segment.go` (`MediaSegment.Validate` per segment, `ComputeCoverage` for the coverage claim — duplicate media and fabricated coverage fail closed) and re-derives the canonical-JSON seal byte-identically to the slice-1 TS `canonicalJson` (pinned by a cross-language known-answer digest). BZ282–BZ284 registered in `reducererr.codeClass` + `meet/errors.go` bzSlug + `docs/reducer-error-codes.md`. Truthful locality end to end: a registered local package exports nothing centrally (the existing BZ281 local_only arm) — registration stores a RECEIPT, never a claim of retained central bytes. pgTAP: `tests/meet_local_capture.pg` (75) + `tests/meet_local_capture_rls.pg` (9, COVERED in both RLS allowlists).

**Durable admitted re-mint fence (V270 [V270__meet_lobby_mint_fence.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V270__meet_lobby_mint_fence.sql) + an extension in `reducers/meeting_lobby.sql` — occ_bcdf321's reducer half, the ER5 s02 named follow-up):** `meeting_lobby_mint_fences` — ONE immutable window row per admitted join request (`join_request_id` PK → the request, `meeting_id`, the row-derived `g:`/`u:` `identity`, `first_mint_at`, `expires_at`, a CHECK pinning the horizon to exactly `first_mint_at + interval '15 minutes'` — `admittedReMintWindow`, the V125 pending-expiry interval, as a table constant never a tunable). FORCE RLS with ZERO policies (the V168 `identity_media_admissions` deny-all posture — a worker/reducer-plane capability ledger with no user-data read surface; COVERED in the denial allowlist, auto-excluded from the allow guard). The new `meeting_lobby_mint_fence(p_request_id)` (SECURITY DEFINER + `apply_worker_ownership` + pinned search_path, the `identity_media_mint_fence` genre) derives meeting/identity from the join_requests row itself, INSERT … ON CONFLICT DO NOTHING + re-read so the FIRST mint wins and no re-mint ever extends the window, and fails closed **BZ329** (`stateMismatch` → 409; `reducererr.codeClass` + golden matrix + `meet/errors.go` bzSlug + `docs/reducer-error-codes.md`) past the window. `meeting_join_request_poll` consults it immediately before BOTH admitted RETURNs (after every shape-deciding arm, so wire priority is unchanged) and catches BZ329 to synthesize its own bare `{"state":"expired"}` shape — the same wire `lobby.go`'s (now second-layer) in-process fence produced. An expired row is never swept: it IS the durable closed marker (sweeping would reopen the window); it cascades away with its request. pgTAP: `tests/meet_lobby_mint_fence.pg` (32) + `tests/meet_lobby_mint_fence_rls.pg` (11). Go-layer proofs: `internal/meet/lobby_test.go`'s `TestReducerMintFence*`.

- **Reducers** (one per file except the sanctioned `meeting_control.sql`/`meeting_recording.sql` multi-function precedent; BZ185–190 = B1, BZ199/BZ200 = B2): `meeting_create` (host-only; §E drops the dead `settings.recording` stub — recording truth is `meeting_recordings`), `meeting_join` (org-open — any authed user, no invite precondition, composes the LiveKit grant spec), `meeting_control.sql` (`meeting_lock`/`meeting_set_guest_allowed`/`meeting_set_role`/`meeting_kick`/`meeting_end` — kick=ban via `banned_at`, re-admit only via a role reassignment; `meeting_end` returns `room_name` for the gateway's `DeleteRoom` call and, since B2, flips a bound in-flight recording to `stopping` in the same transaction while an UNBOUND `requested` recording fails DIRECTLY to `failed`, never `stopping` — plan delta 11's wedge-4 fix; since B3 Task 2, `meeting_kick` RETURNS TEXT — the target's CURRENT room (F1), plus a `breakout_id` clear and a D13 bridged-`chat_channel_members` delete; `meeting_end` also closes every open breakout in the same txn), `meeting_lobby.sql` (`meeting_join_request_create`/`_poll`/`meeting_admit`/`meeting_deny`/`meeting_requests_expire` + the V270 `meeting_lobby_mint_fence` — worker-owned `SECURITY DEFINER`, the unauthenticated guest surface has no caller GUC; `meeting_admit` carries B2's BZ199 arm 2, a guest admit blocked while a recording is `requested|active|stopping`), `meeting_read.sql` (`meeting_list`/`meeting_get`/`meeting_get_by_slug` — org-open reads; B2 extends `meeting_get` with `recordings[]`/`attendance[]`, both populated ONLY for a `meeting_attendee_role` host/cohost, empty-array anti-oracle otherwise), `meeting_participant_event.sql` (the webhook-fact rail — never raises; the `room_finished` arm shares the [terminal transition](DOX.md#meet-reconciliation) with `meeting_end`), `notify_meet_state.sql` (fan-out push; B2 adds `recording_state`/`recording_ready` to the event list, no code change — the function validates nothing). **B2's `meeting_recording.sql`** (new file, one-concern multi-function, the `meeting_control.sql` precedent): `meeting_recording_active(meeting_id)` (the ONE envelope/banner predicate, `SECURITY DEFINER` so it stays truthful for a not-yet-participant caller — a prejoin member, a guest on the public poll), `meeting_recording_start` (host/cohost, live meeting, no in-flight recording, no guest ADMISSION — BZ199 arm 1, `SELECT … FOR UPDATE` on the meeting row, the same lock `meeting_admit`'s arm 2 serializes against — `FOR UPDATE` not `FOR NO KEY UPDATE` since it must also conflict with the `FOR KEY SHARE` a participant-row FK insert takes), `meeting_recording_bind_egress` (idempotent bind of the gateway staging key and validated nonempty Egress ID — NEVER derived from `egress_ended`), `meeting_recording_stop` (host/cohost; returns `{recordingId, egressId}` for the gateway's `StopEgress` call), `meeting_recording_event` (the `egress_*` webhook-fact rail — never raises, mirrors `meeting_participant_event`'s contract exactly: unknown room/egress id, a replay, out-of-order delivery are all silent no-ops), `meeting_recording_ingested` (worker-only completion, `pending_ingest → ready` + node/version ids, idempotent on a replayed same-node-id call). **B2's `meeting_space_ensure`** (new file, worker-owned `SECURITY DEFINER`, the `chat_space_ensure` clone): lazy per-meeting Drive space provisioning — deliberately carries NO `upload_max_bytes` (cloning `chat_space_ensure`'s 100 MiB `export_policy` cap would fail every real recording at BZ148), `quota_bytes NULL`, `classification='regular'`.
- **`meeting_attendee_role(meeting_id,user_id)`** (V129, a second `SECURITY DEFINER` scope helper): `meeting_member_role` filters `left_at IS NULL` and `meeting_end` mass-stamps `left_at` — it is DEAD for every post-end surface. This helper reads the HISTORICAL participant row instead (host/cohost count regardless of `joined_at`; a plain member counts only with the webhook-fed `joined_at` stamp; `banned_at` excludes; no `left_at` filter) — gates the `meeting_recordings` SELECT policy, `meeting_get`'s `recordings[]`/`attendance[]`, and `drive_member_role` v3's meeting arm.
- **`drive_member_role` v3** (V129, extends the V120 chat-bound-space COALESCE chain): a third arm derives `manager` (host/cohost, `joined_at` NOT required) / `viewer` (attended member) from `meeting_participants` for a meeting-bound space — zero membership mirroring, the DES-009 governance guards (owner-grants-nothing, no ad-hoc `drive_space_members` rows, immutable-via-Drive-app for a registry-referenced node) extend verbatim via one guard clause per site in `drive_member_grant`/`drive_node_{trash,move,rename}`/`drive_file_put_version`.
- **BZ199/BZ200** (`reducererr.codeClass`, this migration's sole registration site per the B2 plan's ownership split): BZ199 `ClassForbidden` — the guest⇄recording exclusion, both arms; BZ200 `ClassConflict` — any other recording state-machine conflict.
- **Four wedge states** (§6.4, swept by the [Meet worker](../server/crates/domains/meet/src/worker.rs), not a reducer): a stale unbound `requested` row; an `active`/bound-`requested` row whose egress vanished from `ListEgress` with no fact; a `stopping` row still SFU-active; and the plan-delta-11 addition, a `stopping` row with `egress_id IS NULL` (fixed at the origin in `meeting_end`/`room_finished`, belted in the worker).
- **Huddle Slack semantics ([V131__meet_huddle_audit.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V131__meet_huddle_audit.sql), pipeline-review fix):** `meetings.chat_channel_provisioned boolean NOT NULL DEFAULT true` distinguishes a channel `meeting_create` provisioned FOR the meeting (`true` — the ad-hoc/no-`p_chat_channel_id` path, auto-membership on join/admit is correct) from a huddle bound to a PRE-EXISTING channel/DM (`p_chat_channel_id` passed — `false`). `meeting_create` sets it on both paths in the same statement that stamps `chat_channel_id`. `meeting_join.sql` and `meeting_lobby.sql`'s `meeting_admit` both gate their `chat_channel_members` auto-add on `chat_channel_provisioned = true` — a non-member who joins (or knock-admits into) a huddle launched from a private channel/DM gets the MEETING only, never the bound channel's history (closes a DES-008 gap: org-open, enumerable-by-id meeting join was granting permanent full-history chat access). `meeting_get`'s envelope gains `chatChannelMember` (`meeting_read.sql`) — whether the CALLER is actually a member of the bound channel, since `chatChannelId` alone no longer implies it. **Audit-chain coverage (same fix):** `meeting_join`'s provisioned-channel insert and `meeting_kick`'s D13 bridged-membership DELETE (`meeting_control.sql`) both now call `chat_access_audit` (member.join / member.remove) when `feature.chat_compliance` is ON — these two Meet-side membership mutations previously bypassed the A4a chain entirely, since they write `chat_channel_members` directly rather than through `chat_channel_join`/`chat_member_remove`. `chat_org_defaults.sql`'s `chat_org_default_set` backfill and `chat_autojoin_defaults` provisioning hook gained the same coverage (one `member.join` act per newly-added/autojoined member). **Residual closed (pipeline review, same wave):** `meeting_admit`'s (`meeting_lobby.sql`) member-knock path now writes a `member.join` act too — the `chat_org_default_set` actor/target shape (admitter `p_user_id` is the actor, admitted `v_req.user_id` is the target), an `INSERT..SELECT ... RETURNING channel_id INTO v_channel_id` gated on `FOUND` so a re-admit of an already-member (`ON CONFLICT DO NOTHING`) writes no duplicate act. pgTAP: `meet_create.pg`/`meet_join.pg`/`meet_lobby.pg`/`meet_control.pg`/`meet_read.pg` all extended; `meet_lobby.pg` gained the admit-audit-with-compliance-ON block (act lands + `verify_chat_audit_chain` stays valid). **Confirmation-review fix (access-loss regression):** `meeting_kick`'s D13 DELETE was NOT gated on `chat_channel_provisioned` like the re-INSERT paths were — kicking a legitimate pre-existing member of a huddle-bound channel permanently deleted their channel membership, with no path to ever restore it (the re-INSERT paths are provisioned-gated). The DELETE's WHERE now adds `AND m.chat_channel_provisioned`, so it only ever fires for a channel the meeting itself provisioned. `meet_control.pg` gained a huddle-kick block proving the membership row survives a kick and no `member.remove` act is written for it.
- **Native-RLS W4 write policies ([V134__meet_chat_write_policies.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V134__meet_chat_write_policies.sql) — the B1 live-gate flip blocker closed; `native-rls-backstop.md` W4 continuation, TODOS.md "Meet B1" ledger item 1):** under the flipped runtime (`setjoin_app`, NOBYPASSRLS) the meet tables were SELECT-only and `meetings`/`chat_channels` had no UPDATE policy — every Meet write and chat's `change_seq` send rail were denied (meeting_create 500'd live). V134 adds, all scoped via the ARCH-018 DEFINER helpers + the `app.current_user_id` GUC, fail-closed without it: `meetings` SELECT → **org-open** (any authed GUC — the LOCKED `meeting_read.sql` read posture; the denial proof is now the no-GUC fail-closed arm) + UPDATE (owner ∨ host/cohost — the owner arm is load-bearing for `meeting_create`'s pre-participant-row chat-bind UPDATE); `meeting_participants` SELECT gains self (`user_id = guc`, no liveness filter — `meeting_join`'s ban check + rejoin, `meeting_list` post-end) and `meeting_attendee_role` (post-end attendance/recordings) arms, INSERT/UPDATE = self ∨ host/cohost; `meeting_join_requests` UPDATE = host/cohost (the decide surface; create/poll stay DEFINER-only); `meeting_breakouts` INSERT/UPDATE = host/cohost; `meeting_recordings` INSERT (`started_by` pinned to the caller) + UPDATE = host/cohost via `meeting_attendee_role`; `chat_channels` UPDATE = member (the send rail — send/edit/delete/pin all bump `change_seq` as ordinary members; rename/archive stays owner/admin app-level, compliance columns stay DEFINER/trigger-guarded); `chat_channel_members` gains the `chat_members_meet_bridge` INSERT arm (a meeting cohost whose chat role is plain 'member' admitting a knock into a PROVISIONED channel — V131-gated) and the read-only `chat_members_public_read` SELECT arm (public non-archived channel rosters are discoverable — `chat_browse_channels`' memberCount, DES-008). **Four reducers became worker-owned SECURITY DEFINER** (pinned `search_path`, `apply_worker_ownership`), each per the "cannot pass any sane policy" criterion: `meeting_participant_event` + `meeting_recording_event` (the LiveKit webhook receiver runs on the APP pool with no caller GUC — `internal/meet/webhook.go`; the `meeting_lobby.sql` precedent), `chat_dm_open` (peer founding-member rows are cross-member inserts), `chat_member_remove` (the Q7 owner-succession promote runs after the leaver's own row is gone — invoker rights would silently no-op it and orphan the channel). Worker-path writers (purge sweep, drains, reconcile legs, `meeting_recording_ingested`, `meeting_requests_expire`, admin consoles) deliberately get NO policies (BYPASSRLS); deny-all tables stay deny-all. **⚠️ Residual, Go-side (NOT closed by V134):** `internal/chat`/`internal/meet` handlers never set the `app.current_user_id` GUC (unlike drive's `dbscope.RunUserScoped`) — until that W4 Go leg lands, these policies are proven only under the pgTAP as-`setjoin_app` harness, and the flipped runtime still fail-closes every chat/meet route. Role-ladder escalation inside one tenant (e.g. a member UPDATEing their own membership `role`) is deliberately NOT re-policed here — RLS is the tenant-isolation backstop, reducers are the RBAC authority (ARCH-006; the V119 `chat_members_scope` posture).
- pgTAP: `sql/tests/rls_meet.pg` (B1 FORCE-RLS denial + the V134 full-lifecycle flow AS `setjoin_app` under FORCE — create → join → promote → lock → knock/cohost-admit → webhook-live → record/bind/stop/settle → breakouts → kick/ban → end → post-end attendee reads, plus the write negatives), `sql/tests/rls_meet_recording.pg` (B2 FORCE-RLS denial + the post-end `meeting_attendee_role` survival assert + the V134 WITH CHECK denial), `sql/tests/rls_chat.pg` (V119 denial + the V134 send/edit/react/watermark/soft-delete rail as `setjoin_app`, the DM-open/succession DEFINER proofs, the public-roster breadth arm), `sql/tests/meet_create.pg`/`meet_join.pg`/`meet_control.pg`/`meet_lobby.pg`/`meet_read.pg` (B1), `sql/tests/meet_recording.pg` (B2 — state machine, both BZ199 arms, the wedge-4 terminal-state assert, webhook idempotency), `sql/tests/meet_breakouts.pg` (B3 breakouts), `sql/tests/meet_captions.pg` (B3 Task 13 — `meeting_captions_set` + the envelope keys).
- Go: `internal/meet/` — see `mailserver/internal/AGENTS.md`'s `meet` row for the full route/worker/Egress-seam breakdown; full contract + honesty ledgers: `mailserver/internal/meet/AGENTS.md`. Webmail: `webmail/AGENTS.md`'s Meet entry.
- Spec/plan: B1 `retired-docs:superpowers/plans/archive/2026-07-12-meet-B1-core.md`; B2 `retired-docs:superpowers/specs/2026-07-15-meet-B2-recording-design.md` / `retired-docs:superpowers/plans/archive/2026-07-15-meet-B2-recording.md`.

### Chat compliance — A4a records lifecycle + A4b oversight (`dbschema/V126__chat_compliance.sql`, `dbschema/V127__chat_oversight.sql`, `reducers/chat_*.sql`)

`feature.chat_compliance` DEFAULT OFF (the per-user send rate limit, Task 10,
is the one deliberate exception — it ships live, gated on nothing). V126
adds six `chat_channels` columns (`classification`/`retention_days`/
`worm_mode`/`legal_hold`/`legal_hold_reason`/`last_purged_seq` — the last is
provenance only, never a replay cursor: `chat_messages.seq` is re-stamped on
edit/delete, so the purged set is NOT a contiguous seq range) + a
`chat_channels_gxp_knobs` CHECK (a `gxp` channel's `retention_days`/
`worm_mode` may never be NULL — a DB fact, not a reducer promise); the
per-channel audit chain table `chat_audit_log` (`(channel_id, id)` PK, FORCE
RLS + **zero policies** — deny-all, the `chat_link_previews` precedent, so a
legal hold stays invisible to the custodians it targets); `chat_retention_policies`
(org config, `effective_at DEFAULT now()+7d`, no RLS — no `user_id` column,
not R4 territory); `chat_send_counters` (user-keyed, [V132__chat_send_counters_rls.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V132__chat_send_counters_rls.sql)
retrofits FORCE RLS + a self-scoped `chat_send_counters_scope` policy —
pipeline review security finding #5: the `chat_push_intents` "worker-only,
no RLS" posture this table originally copied does NOT apply to it, since
`chat_push_intents` has no `user_id` column at all while this table is one
row per user). Full narrative contract (the anchor's tamper-evidence guarantee, retention resolution, hold
semantics, the purge order-of-checks, gxp/WORM, the rate limit, the V132
RLS retrofit): `mailserver/internal/chat/AGENTS.md`'s
"Records lifecycle (A4a)" section — this entry covers only the reducer/schema
inventory.

- **Single-homed hold predicate:** `chat_hold_active(p_channel_id)` (SECURITY
  DEFINER, worker-owned) is the ONE thing the `trg_chat_message_hold` BEFORE
  DELETE trigger, the purge sweep's channel selection, and the admin channel
  list/tile/preview reads all call — A4b's per-custodian/per-case hold added
  exactly one `OR EXISTS(...)` arm here (V127 v2, arm 2 = active
  `chat_case_holds` coverage), never three places;
  `scripts/guards/check-chat-hold-truth.sh` guards it.
- **Four V126 triggers:** `trg_chat_channel_no_downgrade_fn` (BZ192, gxp
  classification/retention/worm_mode may only ever get MORE restrictive —
  the drive BZ142 genre) · `trg_chat_message_worm_fn`/`trg_chat_revision_worm_fn`
  (BZ193, immutable inside retention on a gxp channel; `payload`/`seq`/
  `edited_at`-only changes exempt; the revision trigger windows on the
  PARENT message's `created_at`, never the revision row's own) ·
  `trg_chat_message_hold_fn` (BZ194, HINT `type:"litigation_hold"`, BZ015's
  own slug — hold beats retention/WORM by construction, a DELETE physically
  fails). **Trigger-name alphabetical firing order is load-bearing**: `h` <
  `w`, so a held gxp channel's DELETE raises BZ194 (hold) before BZ193
  (WORM) ever fires — the purge sweep's narrowed `EXCEPTION WHEN SQLSTATE
  'BZ015'`-genre catch expects this.
- **Reducers** (one per file, `chat_` prefix; every mutator rides
  `notify_chat_state`, never raw `pg_notify`): `chat_audit_actions` (closed
  catalog, `RETURNS JSONB IMMUTABLE`) · `chat_access_audit` (the chain
  writer — `pg_advisory_xact_lock(hashtext('chat_audit_'||channel_id))` +
  `COALESCE(MAX(id),0)+1`, the `drive_access_audit.sql` shape, BZ191 on an
  unrecognized action) · `verify_chat_audit_chain` (per-row verifier,
  invoker rights) · `chat_effective_retention` (resolution: kind-specific
  beats `'all'`, shortest wins on a tie, override beats policy) ·
  `chat_channel_set_retention`/`chat_channel_set_hold`/
  `chat_channel_set_classification` (the three SECURITY DEFINER +
  `apply_worker_ownership` compliance mutators — `chat_channels`
  has no UPDATE policy, so an invoker-rights UPDATE would match 0 rows
  post-native-RLS-flip; all three raise BZ195 on invalid arguments/toggle-off/
  channel-not-found; the fourth, `chat_custodian_set_hold`, was DELETED in
  A4b Task 5 — superseded by `chat_case_hold_set`, no data migration) ·
  `chat_purge_expired`/`chat_purge_run` (the purge
  sweep + its nightly drain loop — `p_batch_size`/`p_dry_run`, a 90s
  wall-clock budget per run, per-channel `BEGIN…EXCEPTION` isolation) ·
  `chat_chain_anchor`/`chat_chain_anchor_verify` (the nightly digest +
  reconciling verifier — the chain-head notary write to `admin_audit_log`,
  the `chat.compliance_enabled_at` flip-time stamp, per-channel
  `BEGIN…EXCEPTION` + batch bound).
- **`chat_purge_expired` stages Drive nodes into tier 2** (`deleted_at`/
  `purged_at` direct UPDATE) before `drive_node_destroy_hard` reclaims bytes
  — a deliberate, purge-only lift of the chat-attachment never-trash
  posture. See [Drive cleanup and lock order](#drive-version-checkouts).
- **Scheduled-row purge trace (pipeline-review fix F4):** `chat_purge_expired`'s
  expired-`scheduled_actions` `DELETE` (the non-pending `chat_send` bodies,
  N5's "content OUTSIDE `chat_messages`" leg) now `RETURNING id`s into a
  `scheduledDestroyedCount` + `scheduledDestroyedIds` pair folded into the
  SAME `purge.execute` act as the message stats — previously destroyed with
  no RETURNING and no trace at all. `scheduled_actions.id` is a `uuid`
  (no `MIN`/`MAX` aggregate in this PG version, and no meaningful ordering
  over random uuids anyway, unlike `chat_messages`' sequential `bigint`
  identity), so the act carries an honest `array_agg(id)` list rather than a
  fabricated id-range. **Residual closed (confirmation-review fix):** the
  `CONTINUE WHEN v_n = 0` short-circuit used to skip the act entirely for a
  channel with ONLY expired scheduled rows and zero expired messages (N5
  still destroyed those rows — nothing else reaps them — but recorded no
  trace of it, the exact "unrecorded destruction" gap F4 targeted, just on
  the zero-message path). It now reads `CONTINUE WHEN v_n = 0 AND v_sched_n
  = 0` — a scheduled-only channel gets its own `purge.execute` act
  (`purgedCount:0`, `destroyedElems:{}`, the scheduled trace populated), but
  is still excluded from the function's TABLE-returning summary rows and
  `chat_purge_run`'s batch bookkeeping (those stay scoped to an actual
  message purge — an unchanged caller contract). The anchor verifier
  (`chat_chain_anchor_verify`) joins `destroyedElems` on message-id ranges,
  so an empty map there reconciles nothing and breaks nothing. `chat_purge.pg`'s
  p_sched0 case now asserts the act lands with the right shape and the chain
  still verifies.
- **`chat_ediscovery_message_json` projects `payload` (pipeline-review fix
  F3):** the D-B canonical per-message JSON (read + export both inherit)
  previously carried body/revisions/reactions/attachments/poll but not
  `payload` — so retention destroyed unfurl-preview/call-linkage/voice-
  duration content export could never have produced. One additional key.
- **`chat_conversation_list` projects `meetingId`** (`chat_read.sql`,
  pipeline-review fix, webmail-adjacent): the `meetings.id` whose
  `chat_channel_id` equals this channel, or `NULL` for an ordinary channel —
  the most-recently-active (live over ended, then most-recently-created)
  meeting wins if more than one huddle was ever launched into the same
  pre-existing channel. Lets the chat rail later mark meeting-bridged
  channels; consumed nowhere in this pass (webmail is a later agent's job).
- **Tests:** `chat_compliance_schema.pg`, `chat_audit.pg`, `chat_anchor.pg`,
  `chat_retention.pg`, `chat_hold.pg`, `chat_purge.pg`, `chat_worm.pg`,
  `chat_rate_limit.pg`, `rls_chat_compliance.pg`.
- BZ codes: BZ191–BZ196 — see `docs/reducer-error-codes.md` §BZ191.
- Go: `internal/admin/admin_chat_compliance.go` — see `mailserver/internal/AGENTS.md`'s
  `admin` row. Webmail: `webmail/AGENTS.md`'s Access console
  entry (admin) + the Chat entry (end-user WORM badge/retention notice).
- Spec/plan: `retired-docs:superpowers/plans/archive/2026-07-12-chat-A4a-records-lifecycle.md`.

**A4b oversight ([V127__chat_oversight.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V127__chat_oversight.sql),
`reducers/chat_case_hold_*.sql` + `chat_ediscovery_*.sql` — same toggle,
BZ197/198):** V127 adds three FORCE-RLS **deny-all** tables
(`chat_case_holds` — case FK, one-of custodian/channel scope CHECK,
`ON DELETE RESTRICT` channel FKs; `chat_case_hold_channels` — materialized
coverage, `source IN ('snapshot','join')`; `chat_ediscovery_searches` — the
case record of every reader invocation), the `chat_hold_active` v2
replacement (arm 2), the `trg_chat_member_case_hold` join trigger on
`chat_channel_members` (SECURITY DEFINER + worker-owned — deny-all lookup
would fail OPEN otherwise; both-miss race closed by the shared
`chat_hold_user_` advisory lock), and the `chat.ediscovery` perm seed.
Reducers: `chat_case_hold_set`/`chat_case_hold_release` (durable holds,
coverage = memberships ∪ authored channels, NEVER pruned on leave; release
case-scoped by construction, `hold.release` act only on last-coverage
loss) · `chat_ediscovery_search` (org-unscoped four-leg case search: bodies
incl. soft-deleted, revision `prior_body`, scheduled `chat_send`
pending+failed, attachment filenames) · `chat_ediscovery_read` (channel
window + record-floor data; carries `chat_ediscovery_message_json`, the
canonical per-message JSON single-homed for read AND export) ·
`chat_ediscovery_export_begin` (export acts + chain heads). All write
`search.run`/`export.run`/`hold.set`/`hold.release` acts through the
untouched A4a chain writer — writers only, no catalog migration. Tests:
`chat_case_holds.pg`, `chat_ediscovery_search.pg`, `chat_ediscovery_read.pg`,
`rls_chat_oversight.pg`. Full narrative: `mailserver/internal/chat/AGENTS.md`'s
"Oversight (A4b)" section. Plan:
`retired-docs:superpowers/plans/archive/2026-07-15-chat-A4b-oversight.md`.

### JMAP Contacts (addressbook extension)

A nonempty avatar must be backed by a successful upload from the user behind
the target mailbox. An empty string or JSON null clears it on update. An
omitted field keeps the current photo. Rejections are per contact. Accepted
edits advance the state and emit the contact notification in the same
transaction. Categories are preserved when a patch omits them.

- **`jmap_addressbook_get/changes/set_create/set_update/set_destroy`** — AddressBook CRUD (enforces single default; prevents deleting default). `reducers/jmap_contact.sql`.
- **`jmap_contact_get/query/changes/set_create/set_update/set_destroy`** — Contact CRUD with all RFC 6350 fields (emails, phones, addresses, URLs, avatar); etag regeneration on update.
- **`gal_search()`** — Global Address List: **ORG-WIDE, address-aware** fuzzy search (ADR-004, `docs/adr/ARCH-004-directory-org-scope.md`). A deployment is ONE organization, so the GAL spans every domain/forest — the old `u.domain_id = <home domain>` filter is GONE (it fragmented one org across its own AD domains). Scope + the address set come from the shared `directory_visible_users(p_mailbox_id)` seam (`reducers/directory_browse.sql`), the SAME rule `directory_members`/`directory_search`/`directory_tree` use, so they can't drift. Matches the WHOLE address set — `users.email` ∪ `aliases.email` ∪ `users.ad_upn` — and returns every address on the card under `addresses` (`[{email,type,isPrimary}]`, Exchange GAL parity). `reducers/jmap_contact.sql` (`-- deps: account_scope, directory_visible_users`).
- **`jmap_contact_group_get/query/set_create/set_update/set_destroy`**, **`contact_group_members_set`**, **`expand_contact_group`**, **`bump_contact_group_state`** (A4, V085) — user-created **personal contact groups** (distribution lists addressable as one recipient; distinct from admin/SCIM `distribution_groups`). Owner-scoped (`mailbox_id = p_mailbox_id`); `expand_contact_group` resolves a group to its recipients for compose "send to group"; `BZ044` duplicate name, `BZ045` not-found/not-owned. `reducers/jmap_contact_group.sql`.

### JMAP Tasks

- **`jmap_task_get/query/changes/set_create/set_update/set_destroy`** — Task CRUD with assignee, `linkedMessageId`, `linkedEventId`, categories, recurrence, completion timestamp auto-set on status change. `reducers/jmap_task.sql`.

### Rules engine

Mailbox forwarding runs on new arrivals. A single-rule or all-rule historical sweep skips each whole forwarding rule and continues with later eligible rules. An automatic forward retains the copy unless an explicit discard follows successful queue acceptance and the hold permits removal. The queue uses the original raw message and forwarding envelope sender. An explicit Quick Step can forward a selected stored message, and an administrator can configure separate outbound transport policies.

- **`eval_condition()`** (`reducers/rule_engine.sql`) — evaluates a single condition (fields: `from_addr`, `subject`, `body`, `spam_score`, `size_bytes`, `has_attachments`, `sender_domain`, normalized `list_id` and visible recipient `to_or_cc`; ops: `contains`, `not_contains`, `equals`, `not_equals`, `starts_with`, `gt`, `lt`, `gt_bytes`, `lt_bytes`, `is_true`, `matches_regex`, `in_list`).
- **`rule_conditions_match()` and `eval_conditions()`** (`reducers/rule_engine_or.sql`) evaluate complete stored programs and recursive AND/OR/NOT groups. Every child is validated while message comparisons short-circuit. A malformed leaf or group rejects the whole rule across delivery, retroactive application and saved-rule dry-run. An empty top-level array remains a match-all rule. Regression coverage lives in `tests/rule_conditions_invalid.pg`.
- **`apply_action()`** (`reducers/rule_engine.sql`) — applies a single rule action: `move_to`, `archive` (remove the location tag, retaining other memberships and their UIDs, and notify once with the removed tag), `mute_thread` (remove the location tag and idempotently add the `Muted` tag so `deliver()` mutes subsequent replies and `push_should_notify` stays quiet. Explicit To/Cc recipients break out using trimmed, case-insensitive email matching), `flag`, `mark_read`, `categorize`, `delete` (→Trash), `discard` (hard-delete if not held), `forward_to` (queues to `outbound_queue`), `add_header` (stored as `spam_headers` metadata), `bcc` (appends to `bcc_addrs`, deduped), `append_footer` (idempotent disclaimer append to `body_text`/`body_html`, skipped on the S/MIME encrypted-at-rest path), `redirect` (Exchange parity — REPLACES `to_addrs`/`cc_addrs`/`bcc_addrs` with the target; original addressee dropped, never notified). `apply_action` has no return channel to its caller, so these last 3 mutate the `messages` row directly; `send()` re-reads the mutated columns back into its own parameters right after `apply_rules('outbound')` (step 5.2) so the effect reaches the real SMTP envelope / local `deliver()` fan-out — bcc/redirect are wire-real (they change `outbound_queue_hot.rcpt_addrs`), `append_footer` is not (the outbound path's sole wire artifact is `raw_ref`, never `body_text`/`body_html`; same pre-existing limitation the identity-signature append already has — see rule_engine.sql for the documented upgrade path). NOTE: because `apply_rules`'s WHERE clause only matches non-transport rules on `p_side='server'`, these 3 new actions (like any rule action) only ever fire on the outbound side via an **org-wide transport rule** (`is_transport_rule=TRUE`), never a per-mailbox rule — matching how an admin would actually configure a BCC-archive/disclaimer/redirect mail-flow rule.
- **`apply_rules()`** (`reducers/rule_engine_or.sql`) — evaluates all matching rules for a message; transport rules run first, then per-mailbox; `stop_processing` flag honored. Side `server` (inbound, via `deliver()`) or `outbound` (via `send()`) — note only transport rules (not per-mailbox rules) ever match on the `outbound` side (see the WHERE clause in `rule_engine_or.sql`).
- **Rule templates** use `rule_templates` and `rule_template_visibility` from [V304__rule_templates.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V304__rule_templates.sql). V320 repairs all ten built-in programs in place, preserving IDs, visibility overrides, enabled state, and sort order. The Rust binder provides the bound programs and authenticated primary mailbox to the globally authorized `rule_config_template_create` reducer. It shares the personal creation lock, cap and owner sync effects, and records core admin audit.
- **Rule configuration (#833).** The SECURITY INVOKER personal CRUD reducers bind the authenticated primary mailbox, enforce the 100-rule cap under its row lock and validate the effective program under lock on program edits or when the resulting rule is enabled for server execution. Each mutation writes mailbox audit, advances the Rule entity token and enqueues a sync bell in the same transaction. The gateway delivers these bells to the owner. Retroactive sweep enqueue keeps its own reducer. Transport writes, admin template and visibility writes require a live pipeline assignment without domain, OU or scope-set restrictions and write a core admin audit row atomically. PUT merges supplied values, and system template updates only change availability and ordering. PostgreSQL validates condition operands using the delivery evaluator. The pgTAP proof is `tests/rule_personal_and_template_crud.pg`.
- **Rule scope (V320, #832).** [V320__repair_rule_templates_drop_rules_user_id.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V320__repair_rule_templates_drop_rules_user_id.sql) locks `mailboxes` before `rules` and validates scope and legacy ownership with table constraints across all rows under FORCE RLS. It drops the legacy user column and its dependent index and foreign key. `rules_scope_shape_chk` requires a mailbox for personal rules and NULL for transport rules. Replay verifies the column retirement and the validated constraint definition. `tests/V320__rule_templates_and_rules_user_id.pg` exercises the schema, app isolation, and all ten built-in programs.

### Policy replay and protection

V324 installs `rule_personal_replay` as a stable invoker query. Bind only the
authenticated primary mailbox, proposed conditions and actions. The reducer
checks both actor and mailbox settings against the primary owner and uses
the same validators and matcher as delivery. The app role runs it inside
`MailboxTx<ReadOnly>` under a two-second ceiling. Bound the newest sample to
1,000 messages over 90 days before evaluating conditions. Project body text
only when a body condition exists. Return at most 25 headers for matches and
25 for collisions, with each affected message counted once. The query writes
no mail, rules, audit, trace, notifications or state.

A collision returns a NOT group with the personal-only `protected is_true`
predicate. It accepts no value. Use the current message, thread, sender and
rescue signals when evaluating the predicate at delivery and in sweeps. A
flag set by an earlier rule already applies to subsequent rules. The worker
batches trusted-address lookup once per chunk of protected conditions.
`apply_rules` rejects a provided membership bit from the application role.
See [preview](tests/rule_personal_replay.pg) and
[delivery and sweep](tests/rule_personal_exclusion.pg) for the app RLS,
exception, clipping and persistence tests.

On a personal-to-transport conversion, `rule_config_update` checks global
pipeline authority and validates the effective conditions from the locked
row. A partial update must replace any personal-only predicate with a valid
transport program. A rejected conversion changes neither the rule nor its
audit history. [Scope tests](tests/rules_wave4c.pg) cover both outcomes.

V323 installs `admin_transport_replay` and `admin_dlp_replay` for
`setjoin_worker` only. The caller verifies global authority, commits a
content-free audit and runs a single statement in a separate read-only
transaction with a two-second local ceiling. Both reducers materialize at
most 1,000 eligible messages in descending `(received_at,id)` order over 90 days.
Transport calls the existing validators and condition evaluator. DLP uses
`dlp_candidate_reason` for the first applicable reason with the same POSIX
regex, LIKE, keyword threshold and file limits as enforcement. It returns
only aggregated counts. Neither reducer mutates rules, messages or violations.

Before ordering and limiting a sample, apply `NOT m.is_deleted` and
`rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off)`.
Personal replay also filters by the authenticated mailbox. The same predicate
checks thread evidence without restricting replies to the sample dates.
A header without a local parent needs independent outbound evidence.
No rule application or rescue is required.

`messages.submission_handed_off` is private server metadata. JMAP draft
creation, scheduling, cancellation and undo record false. The normal sender
records true after immediate handoff or local-only delivery. Mixed and
external deferred sends wait for the first worker release, including an
early ForceRetry. A scheduled worker locks the current action and records
true on the exact copy when queueing succeeds. The queue transition and
outcome commit together. Relabeling, `$draft` changes, queue cleanup and
delivery retries cannot change this result. The field is absent from JMAP.

Scheduling, cancellation and EmailSubmission require an unambiguous local
message id. Only the worker supplies actor and envelope metadata. A stale
timestamp cannot authorize cancellation. Removing a redundant action after
a handoff preserves Sent, the outcome and mailbox state. A retained source
draft remains unsent when `onSuccessUpdateEmail` clears its draft keyword.

On first application V323 uses transaction-local worker visibility on the
dedicated owner connection. It sets false only on the exact mailbox, id and
timestamp of unresolved pending, enqueued or processing send actions. This
covers old in-place schedules even when the owner already cleared `$draft`.
Ordinary mail retains NULL and replay avoids per-message action scans.

For older drafts or scheduled copies, accept an exact mailbox, id and
timestamp with a completed send action and its worker's `sent` outcome, or
an unambiguous released queue record. The lookup indexes lead with mailbox
id. Unresolved historical drafts and scheduled copies, including those whose
release evidence has expired, remain outside replay. The fallback never
grants a retroactive rescue.

`rule_hides_message` classifies actions. The seven-argument `rule_protection`
reports independent reply, marked, trusted and rescued signals for one message.
For batches, call `rule_trusted_senders` once per mailbox on its bounded
candidate addresses, then pass the match as argument eight. Derive this flag
only from the server-side lookup. The indexed contact key is bounded and
rechecked in full. Every query binds mailbox ownership, maps user-owned safe
lists through `account_scope`, and runs as the caller under existing RLS.
See [the reducer inventory](reducers/README.md#rule-engine),
[`admin_policy_replay.pg`](tests/admin_policy_replay.pg),
[`rule_replay_handoff.pg`](tests/rule_replay_handoff.pg) and the two-second
[`rule_replay_load.pg`](tests/rule_replay_load.pg) mailbox test.

### Retroactive rule sweeps

V321 adds `rules_retro_sweeps` with forced mailbox RLS and SELECT-only app access.
The migration embeds the affected rules and WorkQueue reducer definitions and ACLs
for `mailctl schema apply`. Keep the latest delivery of each source block byte-aligned with its file in `sql/reducers/`. V322 supersedes the evaluator and both sweep handlers. V324 replaces the evaluator and queued worker for protected conditions. The worker-owned enqueue reducer binds the actor and mailbox GUCs to the mailbox
owner. It locks the mailbox, returns any active duplicate, checks the three-sweep
limit across both stores and records the sweep, mailbox audit, Rule state and first
work item together. Legacy `rules_retro` scheduled actions remain readable by
the app and writable by their worker dispatcher.

`rules_retro_execute_chunk` locks the work item, then the mailbox and sweep, before
evaluating messages. The cursor orders by descending `(received_at, id)` inside
the frozen time window. Both queued and legacy sweeps check current
[submission eligibility](#policy-replay-and-protection) before any action.
Drafts, pending or undone submissions, tombstones and future messages have
no effects. A confirmed handoff is eligible even if a draft flag remains.
[Progress](tests/rule_sweep_eligibility.pg) counts rows inspected, so a
chunk containing only skipped messages advances without claiming matches.
A further candidate after 5,000 processed messages marks the sweep truncated. The message effects, cursor, progress, successor and fenced
completion commit together. A deleted target fails the matching sweep with
`rule_deleted`. The message estimate reflects enqueue time and can differ from
the final processed count as messages arrive or are deleted.

WorkQueue terminal failure and expiry settle only the active matching sequence.
Replay checks the failed sequence for chunks. Both chunk and legacy replay
check deduplication and capacity across both stores under the mailbox lock
before reopening the sweep. The [pgTAP suite](tests/rules_retro_workqueue.pg)
proves progress, recovery, authorization and legacy compatibility.

### Rule attribution and rescue

V322 records a successful personal rule match in `rule_applications` on inbound
delivery and on each historical sweep. The unique identity combines mailbox,
message id and received timestamp, rule id, and sweep UUID (NULL for delivery).
The legacy scheduler supplies its action UUID. A retry cannot apply the same
identity twice inside the retained window. A WorkQueue chunk checks its lease
before work and again at completion. The evaluator reserves an application
before any action runs, including before forwarding. `rule_apply_action`
reports whether each action was admitted, including idempotent repeats.
Missing targets, missing Muted, a discard under litigation hold and
suppressed send-time actions earn no credit. A fully suppressed rule drops
its reservation and still honors `stop_processing`. An admitted companion
earns one match for the program. Failed actions roll back the claim,
`match_count`, `last_matched_at`, Rule state, mailbox audit and sync intent
together. Counters persist for the lifetime of the rule. Audits record the rule
and actor without a message reference.

An owner return through Email/set, Email/recover, QuickStep/apply or IMAP MOVE
must change persisted Inbox membership from absent to present. Quick Steps
compare the endpoints of the complete macro under the mailbox lock. Agent actions,
snooze wakeups, relabeling and self-MOVE do not qualify. A reply counts on
successful user submission. Webmail supplies a local parent id. A single
In-Reply-To header must resolve unambiguously within the mailbox. The draft
and Sent copy carry the local parent id and received timestamp. Agent edits
preserve this pair unless the caller supplies a new reference. Editing the
reference updates the pair, wire header and thread together. Clearing it or
supplying an unresolved reference drops the old association. The pending
agent send digest binds the header, References and exact key. Pre-V322
plain drafts retain their digest. Older staged replies require restaging.

Approval, scheduled send and undoable submission defer the event until
release. A hold stores the resolved pair or explicit null in the private
mail approval payload. The decision wrapper passes only the approved request
id through transaction-local `app.mail_approval_request_id` and restores the
previous value after the call. After locking the mailbox, `send` checks the
privileged caller, approved request, requester, mailbox and submission before
using the stored key. An absent snapshot (including a pre-V322 hold) remains
unresolved. `verified_reply_parent` checks the live parent by mailbox, id,
timestamp and wire reference at handoff. A matching Message-ID on another
message cannot replace it. Drafts, imported flags, cancellation, rejection
and failed sends leave no rescue.

`rule_rescue` marks only live, unrescued applications for the exact local
parent and advances each surviving rule's `rescue_count`, state, audit and
sync intent atomically. A racing retry rechecks the same row lock.

For replay call `public.rule_was_rescued(mailbox_id, message_id, received_at, from_addr)`
inside the authenticated mailbox transaction. The stable invoker checks the
exact local message **or** the sender. Pass NULL for the address to check only
the message, or NULL for both message fields to check only the sender.
`rule_sender_hash` trims ASCII whitespace, lowercases and hashes the mailbox
id and nonempty address with SHA-256. Evidence contains no body or raw
sender. Deleting the message or rule preserves sender protection until
expiry. Deleting the mailbox cascades to its evidence.

The window is `[applied_at, applied_at + 168 hours)`, including for old mail.
A rescue never restarts it. FORCE RLS restricts the app to SELECT of live
evidence in the current mailbox. The predicate also checks time on worker
reads. Each worker host schedules `prune-rule-applications` every minute.
The worker deletes at most 5,000 expired rows per pass in indexed
`(applied_at, id)` order with `SKIP LOCKED`, including idle mailboxes.
The logical cutoff applies during backlogs. See [application tests](tests/rule_applications.pg),
[skipped actions](tests/rule_skipped_actions.pg), [reply tests](tests/rule_replies.pg),
[agent confirmations](tests/agent_reply_confirmation.pg) and
[sweep tests](tests/rule_sweep_attribution.pg).

### Authentication and threat reducers

[ARCH-002](../docs/adr/ARCH-002-shared-db-architecture.md) and [ARCH-042](../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) place authentication and mail in a single cluster and SQL tree. [The auth subsystem](../server/bins/auth/DOX.md) runs inside `setjoind`. It shares the [identity domain](../server/crates/domains/identity/DOX.md) and the server's schema check. A schema mismatch refuses startup before listeners bind.

The [reducer index](reducers/README.md#authentication-and-threat-reducers) lists the lockout, spray detection, recovery budget, reset-token pruning and threat operations. Apply the [database rules](../docs/standards/DATABASE_SECURITY.md) R1–R4 and the [reducer conventions](#reducer-conventions-non-negotiable) to every auth query and reducer. Keep worker-only grants on the lockout and recovery accessors. Preserve their transaction boundaries and the audit notification on lockout escalation.

All auth cases run through `sql/tests/*.pg` with the shared fixtures. They cover auth-attempt isolation, audit immutability, lockouts, spray detection, backup codes, password recovery, push challenges, passkeys, device schema, SSO sweeps and TOTP step-up. Reload a disposable database with `DB_NAME=mailserver_test bash scripts/reload-reducers.sh`. For a focused check run `pg_prove -d mailserver_test sql/tests/{auth_attempts_isolation,lockout_escalate_audit,recovery_budget_accessors}.pg`.

### Auth policy

- **`validate_password()`** (`reducers/auth_policy.sql`) — first enforces the shared 72-byte UTF-8 credential-writer ceiling, then configurable complexity (length, uppercase, lowercase, digit, special) read from `system_config`. Above-bound input is a validation result, never a late bcrypt 500. `STABLE`; called by authserver and gateway.
- **`mfa_status()`** (`reducers/auth_policy.sql`) — reads `system_config.mfa_enforcement_mode` + `feature_toggles.feature.require_mfa`; returns `exempt`, `enrolled`, `enrollment_required`, or `optional` for a user. Password-first `enrolled` means TOTP or Push is challengeable; normalized passkeys are informational/passwordless-only. V318 retires the empty legacy `users.webauthn_credentials` column. A database containing any other JSON value must reconcile its historical data before the upgrade can proceed. The migration preserves `users.webauthn_user_handle` and the active and revoked rows in `passkey_credentials`. `STABLE`.

### Health check & alerting

- **`get_hc_config()`** (`reducers/health_check.sql`) — reads threshold from `system_config` with fallback.
- **`health_check()`** — comprehensive check: replication lag, queue depth/age, DB size, auth failure rate (5-min window), DKIM key expiry, crash events in window, per-month partition existence (current+next month for every month-partitioned table, catalog-derived with the same `pg_partitioned_table` predicate as `create_monthly_partitions()`), consecutive failure escalation window. Writes `health_history`; calls `notify_alerts()`.
- **`notify_alerts()`** — sends email via `send()` to `system_config.alert_email_addresses` after 3+ consecutive errors; sends recovery notification when status clears. Updates `health_alerts`.

### Startup recovery

- [`startup_recovery()`](reducers/startup_recovery.sql) recovers up to 32 expired or legacy outbound claims without replaying uncertain transfers. It repairs tag totals, unread counts and bytes for retained memberships, including secondary labels and IMAP deletion marks. Mailbox quota counts each live message once. The worker pool runs recovery before listeners start and refuses boot on failure. A repair writes `crash_events` and returns a JSONB summary. Verify [startup](tests/startup_recovery.pg), [tag totals](tests/tags.pg) and the Ubuntu restart gate.

### Retention & compliance

- **`tag_retention()`** (`reducers/retention.sql`) — picks the governing `retention_policies` row (domain-specific > global default) for a message at delivery time; inserts into `message_retention_tags`. Called from `deliver()` and `send()`.
- **`enforce_retention()`** (`reducers/retention.sql`) — cron (daily 02:05): locks the message, tag and policy and deletes only when the same delete policy and expiry still apply. Message and mailbox holds and a late `BZ015` veto prevent deletion.
- **`journal_if_policy_matches()`** (`reducers/journal.sql`) — evaluates `journaling_policies`; enqueues to `journal_queue` (BCC-style archive) if matching. Notifies admin on queue backlog >10000.
- **`drain_journal_queue()`** (`reducers/journal.sql`) — cron: materializes `journal_queue` rows as messages in the designated journal mailbox (`FOR UPDATE SKIP LOCKED`).
- **`content_purge_messages()`** (`reducers/content_purge.sql`) — admin eDiscovery hard-delete: skips litigation-held, logs single `admin_audit_log` entry per run. `p_admin_user_id` always logged (R2/R3).
- **eDiscovery search tracking** — `schema/015_compliance.sql`: `ediscovery_searches` table tracks cross-mailbox admin search runs.
- **Litigation hold** — `mailboxes.litigation_hold` flag; `trg_messages_hold_check` trigger blocks DELETE on held messages.
- **MRM templates** (`migrations/V011__mrm_templates.sql`) — Messaging Records Management: admin-defined retention templates applied to mailboxes.
- **Aggregate reports** (historical `migrations/V030__journal_reports.sql`). See [DMARC settlement](reducers/CONTRACTS.md#mail-integrity-v036) and [TLS-RPT sessions](../server/crates/worker-adapters/src/tls_rpt.rs).
- **Admin audit log** (`migrations/V050__admin_audit_log.sql`) — append-only log for all admin actions.

### Identity batch retries in V036

V036 removes direct `setjoin_app` execution of
[`identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)`](reducers/identity_source_batch_begin.sql).
The only runtime role with direct access is `setjoin_worker`, which owns
this `SECURITY DEFINER` function. Keep `PUBLIC` access revoked and the
search path at `pg_catalog, public, pg_temp` through reload and role repair.
The [SCIM wrapper](reducers/identity_source_scim_apply.sql) passes five
arguments to the same function. The sixth argument defaults to `NULL::uuid`.
The app cannot call `identity_source_batch_begin` directly with either five
or six arguments. AD and LDAP must supply the current lease holder's UUID,
including on retries.

Begin locks the active source and verifies its generation. A fresh batch
stores up to 500 distinct objects and a cursor of at most 4,096 bytes.
Only the first begin publishes `pending_cursor` and its digest. For a
`staged`, `draining`, `blocked` or `completed` batch, a begin retry must
include the entire page under the same source and batch UUID. Order may
change. The generation, cursor digest and count must match.
Each stored `objectKey` must appear
once with the original `immutableSubject` and sanitized JSON payload.
Every entry in a completed batch must be `applied` or `quarantined`.

An exact retry returns `replayed=true` without rewriting inbox rows,
progress or either cursor. Changed membership, conflicting input or a
different unfinished batch raises `BZ240`. Malformed entries raise
`BZ228`. A stale source generation or lost discovery lease raises `BZ229`.
[Resume](reducers/identity_source_batch_resume.sql) returns only pending
keys. [Finish](reducers/identity_source_batch_finish.sql) commits the
cursor and clears the pending cursor once all entries are terminal.
Replaying finish returns the historical receipt and leaves a newer
committed cursor intact. See [connector tests](tests/identity_connector_pipeline.pg).

### SCIM provisioning

- **`identity_source_scim_apply()`** ([reducer](reducers/identity_source_scim_apply.sql))
  uses the enabled source, expected generation, request ID, external subject
  and payload. It stages a [single-entry batch](#identity-batch-retries-in-v036)
  keyed by the request ID, applies the entry and finishes on success in one
  transaction. A guest collision returns a blocked candidate (BZ231) without
  a link or new mailbox. Direct provisioning still rejects this collision
  with BZ221. [V006](#v006-identity-entry-points) removes the unscoped predecessor.
- **`scim_upsert_group()`** (`reducers/scim_upsert_group.sql`) — idempotent distribution group upsert: creates a `personal`-type mailbox plus a `distribution_groups` row (the satellite row is the sole group signal; the `type` column carries no role information).
- **`scim_apply_group_members()`** (`reducers/scim_apply_group_members.sql`) — set-replace SCIM-sourced memberships (delete removed + insert new) in a single transaction.
- **`scim_disable_user()`** (`reducers/scim_disable_user.sql`) — soft-disable a user by external id (`enabled=FALSE`). Session revocation is the **Go gateway's** job (`revokeSessions` → authserver `POST /auth/scim/disable`), not an in-DB notify — fired by both the DELETE-soft and the SCIM PATCH `active=false` paths (the shared `disableUserByID` seam).
- **`scim_delete_user()`** (`reducers/scim_delete_user.sql`) — hard-delete (cascade) or soft-delete (delegate to `scim_disable_user`) per SCIM deletion policy; the Go DELETE handler revokes sessions after either branch.

**Deletion-test verdicts (Wave 7 — shallow pass-through review; do not re-flag).** Four "thin" reducers were deletion-tested against ADR-002 (a named reducer is itself the gateway seam); all four are KEEP:
- `reminders_get` — KEEP: real R1 `mailbox_id` scope + four active-state predicates, shapes the JMAP envelope, member of the uniform `Reminder/{get,dismiss,snooze}` family.
- `failed_scheduled_actions` (`scheduled_actions_admin.sql`) — KEEP: spec'd seam (`specs/2026-06-16-scheduled-actions-design.md`), consumer deferred — admin failed-actions route does not exist yet (`admin_queue.go` serves the OUTBOUND queue). Header softened to "awaiting the admin route".
- `scim_delete_user` — KEEP: the SCIM deprovision contract + soft/hard branch point (the hard `DELETE…cascade` is irreversible logic that belongs behind the seam).
- `scim_disable_user` — KEEP-not-fold (conservative): preserves `scim_*`-family contract symmetry and is the shared disable seam for DELETE-soft + PATCH `active=false`. The dead `pg_notify('user_disabled'/'user_deleted')` in both reducers was removed (no subscriber — revocation is Go-HTTP).
- **`scim_token_create()`** (`reducers/scim_token_create.sql`) — the only supported token-creation seam: accepts a bcrypt verifier (never plaintext), validates the exact source key is `kind=scim,state=active`, and stores its source FK atomically.
- **`scim_token_list()`** (`reducers/scim_token_list.sql`) — worker-owned operator inventory used by mailctl; returns source key/state plus only a masked verifier prefix, and keeps legacy unbound rows visible without granting the app role direct source-table access.
- **`scim_record_token_usage()`** (`reducers/scim_validate_token.sql`) — updates `last_used_at` for SCIM bearer auth middleware after `scim_token_lookup()` + bcrypt verification (`#758` retired `scim_list_active_tokens()` unindexed scan fallback; the dead `scim_validate_token()` plaintext-equality function was also previously removed).
- **SCIM tokens** (`migrations/V023__sso_group_provisioning.sql`, source FK added by V156) — `scim_tokens` table with bcrypt hash, expiry, deletion policy, attribute mapping, and normalized source binding.

### Mailbox role model

`mailboxes.type` is `personal`-only — the constraint was tightened to `CHECK (type IN ('personal'))` in `V076__collapse_mailbox_type.sql` (applied after V075). All previous `distribution` and `shared` rows were migrated to `personal` at that point; their satellite rows already carried the role.

Role is derived from satellite tables (the `type` column is never the signal):

| Role | Signal |
|---|---|
| Distribution group | `distribution_groups.mailbox_id` row exists |
| Room | `mailboxes.resource_type = 'room'` + `calendars.resource_type = 'room'` |
| Equipment | `mailboxes.resource_type = 'equipment'` + `calendars.resource_type = 'equipment'` |
| Shared mailbox | `mailbox_delegates` row exists + `mailboxes.user_id IS NULL` |
| Personal | none of the above |

**`mailbox_effective_type(p_mailbox_id BIGINT)`** (`reducers/mailbox_effective_type.sql`) — STABLE admin-display derivation function. Precedence: distribution > resource (room/equipment) > shared > personal. Returns `TEXT`: `'distribution'`, `'room'`, `'equipment'`, `'shared'`, or `'personal'`. Raises `BZ001` if the mailbox does not exist. No account-scope param required (admin-only helper over non-message metadata, called from `RequireAdmin`/`RequirePerm` paths only). Used by the Go admin handler (`internal/admin/admin_mailboxes.go`) to project `mailbox_effective_type(m.id)` in List and Get queries. Resource role for rooms and equipment is carried jointly by `mailboxes.resource_type` (the primary signal, read by `mailbox_effective_type()`) and `calendars.resource_type` (`schema/025_calendar_resources.sql`, mirrors the mailbox signal for CalDAV free/busy and `calendar_book_resource()`).

`expand_group()` dynamic branch (`schema/008_aliases_groups.sql`) filters members with `NOT EXISTS (SELECT 1 FROM distribution_groups dgx WHERE dgx.mailbox_id = mb.id)` — a mailbox backing a group is never enrolled as its own member (was previously `mb.type = 'personal'`, which stopped working once all types collapsed to `personal`).

### Feature toggles

`feature_toggles` table (`schema/038_feature_toggles.sql`) + NOTIFY trigger on change (Go package hot-reloads in <1ms). All toggles seed with `ON CONFLICT DO NOTHING`.

Current toggle keys (all in DB, readable via `get_system_config` / direct query):

| Key | Default | What it gates |
|---|---|---|
| `feature.assist` | OFF | AI compose assist + ops copilot (B4) |
| `feature.newsletter_bundles` | ON | Computed newsletter bundle grouping by List-Id header (B5); absent row treated as TRUE |
| `feature.recall` | (from V074) | Message recall |
| `feature.require_mfa` | ON | MFA enforcement via `mfa_status()` |
| `feature.imap` | ON | IMAP4rev2 server |
| `feature.smtp_inbound` | ON | Inbound MTA port 25 |
| `feature.smtp_submission` | ON | Submission MSA port 587 |
| `feature.ldap_gal` | ON | LDAP GAL server port 389 |
| `feature.caldav` | ON | CalDAV bridge |
| `feature.carddav` | ON | CardDAV bridge |
| `feature.gal_carddav` | ON (V111) | Org directory (GAL) as a read-only CardDAV addressbook at `/carddav/gal/` |
| `feature.kerberos` | OFF | Kerberos/SPNEGO |
| `feature.disable_basic_auth` | OFF (V150) | Disable HTTP Basic auth while retaining Bearer/configured methods |
| `feature.saml` | OFF | SAML 2.0 SP |
| `feature.oidc` | OFF | OIDC RP |
| `feature.ad_sync` | OFF | AD sync engine |
| `feature.journaling` | ON | BCC-style journaling |
| `feature.dnssec` | ON | DNSSEC validation |
| `feature.dane` | ON | DANE outbound SMTP |
| `feature.cert_rollout` | OFF | 2×TLSA rolling rollout |
| `feature.link_protect_rewrite` | ON | URL rewrite in inbound email |
| `feature.link_protect_safebrowsing` | ON | Google Safe Browsing scanner |
| `feature.link_protect_spamhaus` | ON | Spamhaus DBL scanner |
| `feature.link_protect_strict_mode` | OFF | Treat unknown link verdict as malicious |
| `feature.antiphish_display_name` | ON | Display-name spoofing detector |
| `feature.antiphish_lookalike` | ON | Lookalike domain detector |
| `feature.antiphish_contact_graph` | ON | Contact graph impersonation detector |
| `feature.antiphish_strict_mode` | OFF | Treat antiphish Warn as Reject |
| `feature.external_sender_warn` | ON | External labels and warnings on outside senders and recipients |
| `feature.external_sender_name_spoof` | ON | Red pill when display name matches internal user |
| `feature.external_sender_first_time` | ON | Green first-time-sender notice |
| `feature.mdm` | (from V029) | Mobile Device Management |
| `feature.conditional_access` | (from V028) | Conditional access policies |
| `feature.ml_spam` | (from V053) | ML/Bayesian per-user spam classifier |
| `feature.auth_log_*` | various | Auth event logging per method |

### system_config (runtime configuration store)

- `system_config` table (`schema/014_system.sql`) — JSON key-value, per-row encryption flag.
- **`get_system_config(p_key)`** / **`set_system_config(p_key, p_value, p_encrypted, p_updated_by)`** (`schema/048_system_config_triggers.sql`, wired by `V073`) — typed accessors. `set_system_config` fires `pg_notify('config_changed', ...)` for hot-reload.
- Key config keys: `spam_threshold`, `identity_source`, `mfa_enforcement_mode`, `password_*`, `ad_sync_*`, `alert_email_addresses`, `hc_*` health thresholds, `tls_*`, `trusted_proxy_ips`, `default_quota_bytes`, `default_sending_quota_day`, `setup_complete`, `welcome_email`.
- `V018__welcome_email_config.sql` — seeds the `welcome_email` JSONB config (`enabled`, `default_locale`, `locales{en,zh,de}{subject,body_text,body_html}`); consumed by `notify.SendWelcomeEmail` + the admin console `/admin/system/welcome-email`. Idempotent (`ON CONFLICT DO NOTHING`).

### Tag system (Phase 17)

- **Gmail-style multi-label model** (`schema/019_tags.sql`) — `tags` table per mailbox with `exclusive_group` (`location`, `snooze`). System tags: Inbox, Sent, Drafts, Trash, Spam, Starred, Snoozed, Scheduled, Important, Muted. Auto-created by `create_system_tags()` trigger on mailbox insert.
- **`message_tags`** (`schema/030_message_tags.sql`) — partitioned junction table. BEFORE INSERT trigger enforces exclusive group (removes competing tags). AFTER INSERT/DELETE trigger maintains `tags.total_count`, `unread_count`, `size_bytes`, `jmap_state`. The `snooze_until`/`scheduled_at` columns are kept as informational mirrors; the authoritative wake/send instant is a `scheduled_actions.fire_at` row (A6 — the `tags.timer_type` side-channel was dropped by V080).
- **Tag utilities** (`reducers/utils_tags.sql`) — `get_tag_id`, `bump_tag_mailbox_state`, `set_message_location` (lower-level location-group swap, no state bump), `next_imap_uid_for_tag`. (Dead `bump_tag_state` + `untag_message` removed: no production caller; `bump_tag_state` double-bumped the trigger-owned `tags.jmap_state`.)
- **Location swap + draft delete** (`reducers/transition_message_location.sql`, architecture review #2) — `transition_message_location(p_message_id, p_received_at, p_new_location_tag_name, p_mailbox_id)` is the single, state-bumping front door for the `location` exclusive-group swap (asserts ≤1 existing location tag → `BZ035` if corrupt >1; removes it; adds the new location as primary via `tag_message` → `BZ019` if unknown/foreign; pushes once via `notify_state_change(mailbox_id, new_tag_id)`; counters via the `030_message_tags` AFTER triggers). `delete_draft_message(p_message_id, p_received_at, p_mailbox_id, p_notify DEFAULT TRUE)` is the single owner of the "remove location tags (mailbox-scoped, R3) + delete the message row" pattern; `p_notify=FALSE` suppresses the push when the caller already pushed (the `jmap_email_submission` legacy send path, where `send()` already pushed, passing FALSE to keep the no-double-bump invariant). These two replaced the inline location-DELETE-then-message-DELETE that was copy-pasted in `jmap_email_submission` (legacy send) and `rule_engine` (`discard`); `set_message_location` is intentionally retained for non-transition moves (spam/DLP/recall/rule `move_to`/`delete`). Track A2 (Archive) consumes `transition_message_location`.
- **Spam classifier training trigger** (`schema/050_spam_model.sql`) — `spam_train_notify()` trigger on `message_tags` fires `pg_notify` when messages move to/from Spam tag; Go trainer consumes events for per-user FTRL model update.

### Directory & org chart

**ORG-WIDE + one visibility seam (ADR-004, `docs/adr/ARCH-004-directory-org-scope.md`).** A setjoin deployment is exactly ONE organization; email domains / AD forests are mail-routing + AD-sync boundaries WITHIN that org, not tenant boundaries. The directory therefore spans every domain/forest — the `u.domain_id = <home domain>` filter is **removed** from `gal_search`/`directory_members`/`directory_search` (it fragmented one org across its own AD domains and hid sister-domain colleagues). The "who can this caller see" rule lives in ONE place — **`directory_visible_users(p_mailbox_id)`** (`reducers/directory_browse.sql`, STABLE) — consumed by all four directory reducers + `gal_search` + the GAL CardDAV collection (`gal_changes`, below), so they cannot drift apart again. `directory_visible_users` is address-aware: each row carries `addresses` (`[{email,type,isPrimary}]` from `directory_address_set(user_id, email, ad_upn)` = `users.email` ∪ `aliases.email` ∪ `users.ad_upn`) and a flat `address_blob` for case-insensitive matching. `departments` has no `domain_id` and stays org-wide. **Guest P7 (2026-07-22 correction):** mailbox-lessness alone did not hide a guest because the seam starts from `users`; it now excludes every identity carrying a `guest_accounts` discriminator, regardless of invited/active/disabled/expired lifecycle state. This keeps webmail search, tree/member counts, `gal_search`, GAL CardDAV, and Drive's employee picker aligned. **`hidden_from_gal` (bug fix, 2026-07-08):** the seam excludes a user whose primary mailbox has the flag set. The LDAP GAL (`internal/ldap/search.go`) queries `users` directly, not this seam, and still ignores `hidden_from_gal` — see TODOS.md.

- **`directory_address_set(p_user_id, p_email, p_ad_upn)`** — the single owner of a person's full address set: primary ∪ aliases (every mailbox the user owns) ∪ UPN, deduplicated case-insensitively, primary first. STABLE. `reducers/directory_browse.sql`.
- **`directory_visible_users(p_mailbox_id)`** — THE org-wide visibility seam: every enabled non-guest user (no domain filter) whose primary mailbox isn't `hidden_from_gal`, gated only on the caller's mailbox existing (fail-safe for an unknown or mailbox-less guest caller). Guest exclusion is discriminator-presence based, not status based, and MUST call the RLS-safe SECURITY-DEFINER `is_guest_account` helper; a raw `guest_accounts` subquery fails open under `setjoin_app` because that FORCE-RLS table exposes only the caller's own guest row. Returns user columns + `dept_name` + `is_manager` + `addresses` + `address_blob`. STABLE. `reducers/directory_browse.sql`.
- **`directory_tree()`** — recursive CTE department hierarchy; member counts + manager flags are computed from `directory_visible_users` (so the tree math matches members/search). Org-wide (departments have no `domain_id`). `reducers/directory_browse.sql`.
- **`directory_members()`** — users in a department, manager-first sort, paginated — org-wide, address-aware, via the seam.
- **`directory_search()`** — search users by query across display name, the WHOLE address set (`address_blob`), names, department, job title — org-wide, address-aware, via the seam.
- **`org_chart_managers()`** — chain of managers above a user (recursive CTE, max depth 10). `reducers/org_chart.sql`.
- **`gal_changes(p_mailbox_id, p_since_micros, p_since_count)`** — RFC 6578 sync-collection delta for the read-only GAL CardDAV collection (`/carddav/gal/`, `internal/carddav/gal.go`). Change clock = `users.updated_at` (µs, no bump trigger — login writes touch only `last_login_at`, so it's a safe directory-edit clock); visibility = `directory_visible_users`. Returns `{resync, changed:[{id,etag}], removed:[{id}], newMicros, newCount}`; the `(micros, count)` token pair is a hard-delete guard — `p_since_count + newlyVisible - newlyInvisible ≠ currentCount` forces `resync:true` (a disabled/hidden user surfaces in `removed` normally; a genuinely deleted row can't, since its `updated_at` is gone with it, so the count check is the only way to catch it). STABLE, no `jmap_*_state` bump (read-only, nothing mutates). `reducers/gal_changes.sql`. See `retired-docs:superpowers/plans/archive/2026-07-08-gal-carddav-collection.md`.
- **`org_chart_reports()`** — direct + indirect reports below a user (recursive CTE with cycle detection via `path_ids`).

### Guest accounts — G0–G6 substrate and release observability (`dbschema/V143__guest_core.sql` through `dbschema/V148__guest_invite_terminal_lifecycle.sql`, `reducers/guest_*.sql`)

`guest_accounts` is the mailbox-less satellite discriminator and lifecycle authority; `guest_invites` stores only SHA-256 token digests, never raw acceptance tokens. V148 retains `used_at` as the compatibility terminal timestamp and adds exact `terminal_reason` values `accepted|superseded|revoked|expired|legacy_unknown`; old ambiguous terminal rows are honestly `legacy_unknown`. Natural expiry is derived immediately by reads and persisted at `expires_at` by the next locked mutation. `guest_account_host_domain(user_id)` is the SECURITY-DEFINER, worker-owned RLS-safe lookup used by `admin_can_reach` so guest administrative scope keys on immutable ownership rather than the routing-only `guest.invalid` user domain.

### Restore-safe Conditional Access validation (`dbschema/V149__ca_validator_restore_search_path.sql`)

`ca_validate_policy_document(jsonb,jsonb)` recursively validates nested grants and is attached to `conditional_access_policies` as a CHECK constraint. V149 pins its function-local `search_path` to `pg_catalog, public`, so the recursive call resolves while `pg_restore` intentionally uses an empty caller search path. `tests/ca_foundation.pg` exercises that exact restore posture.

### Runtime/test integrity (`dbschema/V150__runtime_test_integrity.sql`)

V150 repairs the anti-phishing contact graph's uniqueness contract: the materialized view intentionally retains historical `(sender_email, sender_name)` identities, so its unique index must cover `(mailbox_id, sender_email, sender_name)`. The old two-column index made the five-minute refresh fail whenever one address used two display names. It also seeds the registry-defined `feature.disable_basic_auth` row OFF so the auth chain's direct startup read and operator feature inventory agree. `tests/antiphish_contact_graph.pg` proves a multi-name refresh succeeds, preserves both identities, and the toggle is present.

### External identity labels (`dbschema/V152__external_identity_labels.sql`)

V152 preserves the operator's current value for the already-default-on `feature.external_sender_warn` row and updates its description to cover External labels and warnings for both outside senders and recipients. It also updates the schema comment for the existing default-on per-user `users.external_sender_warning` setting. `effective_capabilities.features.external_labels` is the organization-toggle ∧ user-setting result projected to the SPA. `tests/effective_capabilities.pg` proves both gates and `tests/external_sender_config.pg` pins the defaults and operator-facing description.

### SSO exact-provider provenance (`dbschema/V153__sso_provider_provenance.sql`)

The V001 catalog includes the identity-model safety floor introduced in the former V153 migration. It seeds `feature.identity_model_v2` OFF and keeps the existing unique effective rows in `distribution_group_members` and `admin_role_assignments`, while `sso_distribution_group_provenance` and `sso_admin_role_provenance` record every exact SAML/OIDC provider supporting an effective grant. Provider keys are trimmed, control-free, and bounded to 255 bytes; provenance FKs cascade only when the effective row is actually removed. `sso_distribution_group_legacy_inventory` snapshots every pre-V153 `source='sso'` membership and `sso_admin_role_legacy_inventory` conservatively snapshots every pre-V153 `granted_by IS NULL` assignment. These ambiguity rows are durable operator inventory, not inferred ownership: provider-specific reconciliation must not delete an effective row while its legacy marker exists. Runtime writes are owned by `authserver/internal/handlers/auth.go`; do not add a global SSO sweep or auto-attribute the legacy inventory. Test: `tests/sso_provider_provenance_schema.pg` plus the DB-backed authserver group-mapping suite.

### Identity deployment ID (`dbschema/V154__identity_deployment_id.sql`)

V154 seeds one immutable, non-secret UUID string at `system_config['identity.deployment_id']`. The mailserver binds AD/LDAP connector-secret EK01 envelopes to this value as AAD, so copied ciphertext fails in another deployment. `ON CONFLICT DO NOTHING` preserves the ID across migration re-entry; pg_dump/restore must carry it with the ciphertext. Test: `tests/identity_deployment_id_schema.pg`.

### Federation identity pair safety (`dbschema/V155__federation_pair_safety.sql`)

V155 inventories pre-existing partial OIDC issuer/subject and SAML IdP/NameID pairs in `identity_legacy_federation_pair_inventory` using only user IDs and missing-half booleans. The column-specific `trg_users_federation_identity_pair_completeness` rejects every INSERT or pair-field UPDATE that does not finish complete-or-cleared with BZ227. It deliberately is not a NOT VALID CHECK: unrelated updates to an inventoried legacy row must remain possible while the operator repairs or clears the pair. Test: `tests/federation_pair_safety_schema.pg`.

### Normalized identity source/link shadow substrate (`dbschema/V156__identity_source_link_substrate.sql`, `V157__identity_authority_shadow.sql`)

V156–V157 expand the schema without changing a served reader or enabling `feature.identity_model_v2`. `identity_sources` is the immutable-key source catalog; `user_identity_links` reserves every source+opaque-subject pair across active links and detached tombstones; `user_lifecycle_authorities` enforces one local or exact active provisioning-link authority per member person. Link events are append-only, candidates never authorize, and durable inbox/lease records fence discovery by source generation. Every per-person/evidence table is worker-only `ENABLE`+`FORCE RLS`, owned by `setjoin_owner`; no general app policy exists.

The deterministic legacy backfill uses only AD objectGUID, source-scoped SCIM externalId, OIDC issuer+subject, and SAML IdP+NameID. Email, UPN, display name, and LDAP-without-a-proven-immutable-attribute never create a link. Guest and mailbox-less/unclassified user shapes are excluded with BZ239. `identity_legacy_backfill(after,limit)` is bounded to 500 and restart-safe; `identity_shadow_compare(user)` persists only digests and enum/redacted facts in the mechanical divergence ledger. `identity_source_upsert` owns capability validation, generation CAS, and config-change notification. BZ228–BZ240 are the reserved normalized-identity error range. Tests: `tests/identity_source_link_schema.pg` and `tests/identity_source_link_behavior.pg`.

### Identity connector, authentication, authority, transition, cutover, source-management, and match-decision rail (`dbschema/V158__identity_connector_batches.sql` through `V166__identity_match_decisions.sql`)

Every reducer writing `user_identity_links` must follow
`docs/standards/IDENTITY_CONCURRENCY.md`. The standard records the current
writer taxonomy, lock order, generation rules, cross-transaction mint fence,
and the machine-guarded inventory.

V158 makes connector discovery durable: a generation-fenced source lease stages at most 500 sanitized inbox objects plus a pending remote cursor, workers apply or quarantine every object, and only an entirely terminal batch commits the cursor. AD and LDAP restart by reacquiring the expired lease and draining the exact unfinished batch before any remote read, so recovery never invents a conflicting UUID. AD, LDAP, and SCIM feed this same reducer pipeline; entry and attribute apply both require the current active source generation plus the exact pending inbox generation before a person write. V159 adds normalized SAML/OIDC resolution, JIT, authenticated link, and unlink reducers. Federated identity is issuer/source plus opaque subject; up to eight active authentication-only links may coexist, while the first complete legacy scalar pair remains the rollback projection.

V160 activates source-scoped attribute authority and exact SSO entitlement provenance. A source reconciles only grants it owns; legacy ambiguous inventory blocks destructive attribution. Terminal connector pages reconcile `manager_id` only through the same source's immutable-subject link and source-owned authority, clearing stale manager authority when the manager fact is absent or unresolved. V161 owns the authoritative 15-state/31-edge `directory_to_local` protocol; the additional recovery edge resumes the exact failed mandatory effect of an already-committed rollback instead of misrouting it into the forward queue. `identity_recovery_available` is the one strict recovery predicate: an enabled password, an unrevoked passkey, or another active authentication link on an active source; revoked factors and paused sources do not count. A canonical preview is valid for 15 minutes; request, independent break-glass approval, execution, exact-effect retry, and rollback bind the stable transition ID, preview digest, transition generation, reason, and per-command idempotency. Retry itself requires the caller's expected generation and is phase-fenced: forward effects cannot restart after rollback authority commits, and rollback effects cannot run before it. `identity_transition_challenges` are durable five-minute browser handoffs with a non-secret ID-derived display code. Only challenge completion with HTTP-verified semantic AAL2 (`aal2`+`mfa`+two concrete factors), exact session/factor digests, and unchanged actor+transition+digest+generation atomically creates one `identity_transition_elevations` row; ordinary session-wide AAL2 is never accepted directly. Protected execution and every rollback require a different active break-glass approver with a separately completed challenge/elevation and a four-hour approval. Cancel and rollback-preview require explicit caller expected-generation CAS.

Execution uses person→source→opaque-subject→link lock order, repeats reach/recovery/protection and source/link/lifecycle generation checks, consumes authorization atomically with `authorized→executing`, commits lifecycle/link truth first, revokes auth sessions in-transaction, and then persists exact LiveKit/subscriber effects. `identity_transition_admission_allowed` is the single RLS-safe fence used by auth token mint and Meet main/breakout grants: a committed journey denies admission until mandatory auth/SFU effects are completed or explicitly disposed. Subscriber notice is visible and exactly retryable but never security authority. Retry names one failed `effect_id`; generic retry is forbidden, and rollback mandatory retry resumes `rolling_back` rather than the forward phase. Rollback is available only before the four-hour/new-login/irreversible-effect boundary and receives a new 15-minute preview, step-up, and approval; it restores the recorded authority snapshot while preserving subject tombstone/event history. The rollback preview snapshots source generation/state plus a non-secret posture digest, and rollback revalidates that posture before consuming elevation or mutating authority. The unconditional `identitytransition` worker must use `identity_transition_effect_claim|complete|fail`: claim never selects failed effects, mandatory failure enters `failed_recoverable`, optional notice failure remains a warning, and mandatory convergence reaches `completed` or `rolled_back` while notice may drain afterward. `identity_link_events_metrics_action_idx` is the narrow partial index for the 30-second auth/grant event counters.

V162 separates admission (`feature.identity_transitions`) from normalized reads (`feature.identity_normalized_reads`) and adds per-source `legacy|shadow|canary|normalized` read mode. V163 binds SAML/OIDC sources to exact provider keys and stores bounded per-user canary cohorts. `identity_upgrade_canary` is source-generation fenced; `identity_upgrade_rollback` disables normalized reads/transitions and restores shadow mode without deleting evidence or stranding accepted effects. Every global rollback appends one source-null `identity_link_events` audit row with the exact actor/reason plus bounded source/cohort counts, including a replay when every source is already shadow, so the mandatory reason is never discarded. V164 creates an explicit local lifecycle authority when the first primary personal mailbox is provisioned, upgrades it atomically when AD/LDAP/SCIM takes lifecycle authority, excludes mailbox-less guests structurally, and cascades the local authority only for explicit person erasure; retained links/events still block linked-person deletion.

V165 adds the operator source lifecycle without enabling any identity feature flag. `identity_source_config_apply` is secret-free draft create/update with generation CAS and request-digest-bound durable idempotency. `identity_source_secret_set` accepts only a gateway-encrypted envelope and retains at most one prior ciphertext for a bounded rotation grace. `identity_source_lifecycle` is the only `draft → validated → active → paused → active → retired` authority; retirement is terminal. Pause and retire fence new discovery and person mutation by generation and remove leases. An already-terminal accepted batch may still finish and commit its cursor after the lifecycle bump; a pending stale entry cannot mutate a person under the old generation. Operation receipts are worker-owned `ENABLE`+`FORCE RLS`; audit and results contain secret posture/name only, never secret bytes or ciphertext.

V166 adds the bounded People detail and explicit match-decision authority without enabling a feature flag. `identity_match_record` stores only redacted explanation plus a SHA-256 evidence digest and deduplicates an open generation-bound fact. `identity_match_decide` accepts `link|create|reject|defer` with exact generation, actor/key/request-digest replay, and append-only decision history, but `create` deliberately fails with typed BZ234 until an exact batch-bound insert-only account seam exists; it must not call the legacy update-capable provisioning reducer. Email/UPN remains non-authoritative soft evidence; protected link takeover raises BZ236 and must use the independently approved transition rail. `identity_person_read` is reach-scoped, excludes Guest/mailbox-less shapes, fingerprints external subjects, and caps grants and histories. The V166 decision table is `ENABLE`+`FORCE RLS`, `setjoin_owner`-owned, worker-only, and update/delete trigger-protected.

V167 adds the unconditional operator-job rail without enabling any identity flag. `identity_jobs` and `identity_job_results` are worker-only `ENABLE`+`FORCE RLS` ledgers retaining bounded sanitized state for seven days. Backfill claims at most 500 people, emits one exact result row per person, and uses `identity_job_batch_settle` so result persistence and progress/terminal settlement are one transaction. Diagnostic jobs produce a checksum-bound ZIP no larger than 25 MiB and audit create, ready, download, expiry/delete without storing raw subjects, email, assertions, credentials, profiles, or customer content. `identity_doctor` is read-only and names blocker facts/actions, including two enabled break-glass administrators; inventory export caps at 10,000 people and omits PII/secret values. Upgrade preflight has a stable checksum excluding `generatedAt`; backfill start recomputes it atomically. Canary requires at least seven completed syncs whose successful observation rail spans 24 hours, no non-terminal batch, and zero critical/missing/undispositioned divergence. The gate counts the rail rather than only the newest seven rows, so the default 15-minute connector cadence can qualify after 24 hours; the API caps `completedSyncs` at the documented target of seven. Retirement is evidence-only and never drops rollback-era schema.

### Identity security hardening (`dbschema/V168__identity_security_hardening.sql`)

V168 source-scopes SCIM groups with `distribution_groups.scim_source_id` and a
composite source/external-ID key, then removes the obsolete source-agnostic
group reducer overloads. Group membership resolves exact active provisioning
links from that source, excludes Guest, rejects unresolved/foreign subjects
atomically, and preserves non-SCIM provenance. `identity_jobs.failure_count`
separates the 20-failure terminal budget from unbounded claim/recovery telemetry
in `attempt_count`. `identity_media_admissions` is worker-only FORCE RLS;
`identity_media_mint_fence` holds the per-person transition lock, records a
60-second member grant plus a 15-second eviction margin, and transition
execution/rollback snapshots the resulting horizon for repeated SFU eviction.
`identity_auth_local_mint_fence` gives every non-SSO token completion the same
transactional person/generation/transition serialization as normalized SSO.
Tests: `scim_apply_group_members.pg`, `scim_reducers.pg`,
`identity_operations.pg`, `identity_transition_protocol.pg`, `meet_join.pg`,
and `rls_identity_model.pg`.

### SCIM Group generation fence (`dbschema/V169__scim_group_generation_fence.sql`)

V169 removes every interim Group reducer signature that lacked the token-bound
source generation. `scim_upsert_group`, `scim_delete_group`,
`scim_apply_group_members`, and `scim_remove_group_members` now take
`p_expected_generation`, lock the exact active SCIM source `FOR SHARE`, and
raise BZ229 for stale generation or BZ224 for inactive source before mutation.
This covers create, rename, delete, membership replace/add, and membership
remove. Removal resolves an existing source-owned membership through the
durable same-source provisioning subject even when that identity link is
suspended; add/replace continue to require an active link.

### Federation configuration notifications (`dbschema/V170__federation_config_notifications.sql`)

V170 makes `system_config` and `saml_sp_registrations` emit canonical
`config_changed` events for insert, update, and delete. SAML always emits
`saml_sp`; OIDC provider documents retain their bounded
`oidc_provider_<key>_config` key so authserver can reload the authoritative
cache without accepting unrelated prefix collisions.

### Authenticated-link and unlink session security (`dbschema/V171__identity_link_session_security.sql`)

V171 adds worker-only FORCE-RLS one-use link elevations bound to exact user,
session JTI/hash, provider, and ten-minute maximum expiry. Link authorization
and `revoke_user_sessions` use the same per-person advisory lock; revocation
deletes pending elevations before it records the denylist event.
`identity_auth_unlink` revokes OAuth/web/WS state and writes exact
`identity_session_eviction_intents` for every current LiveKit admission or
meeting participant in the same transaction. Tests:
`federation_config_notifications.pg`, `identity_link_session_security.pg`, and
`rls_identity_model.pg`.

### Admin-authority and revocation bounds (`dbschema/V172__admin_authority_and_revocation_bounds.sql`)

V172 defines the global transaction-scoped `admin_authority_fence`. Statement-
level BEFORE triggers acquire it ahead of every table mutation that can change
live admin reach; sensitive reducers acquire it before person/principal locks.
The fence uses the project protocol constant `831755170172` in PostgreSQL's
single-BIGINT advisory-lock namespace; do not derive it from a relation OID or
change it across mixed-version nodes.
It also makes `session_revocations.expires_at` mandatory, backfills legacy rows
to the 31-day access-token window, and adds active all/JTI/family plus expiry
indexes. Audit history remains in `admin_audit_log`; the bounded table is only
the live enforcement set.

### Bootstrap administrator authority (`dbschema/V173__bootstrap_admin_authority.sql`)

V173 closes the fresh-install RBAC gap where `ensure_default_admin` created a
local-admin marker but no governed assignment after the legacy IsAdmin bridge
was removed. The forward repair grants built-in Super Admin only when there is
exactly one enabled local-admin candidate, no live governed admin anywhere,
and the candidate has no assignment. Ordinary members may already exist, but
multiple local-admin candidates or an existing live governed admin make the
state ambiguous and elevate nobody. The reducer now creates the same
self-attributed assignment atomically with the user and primary mailbox.
`tests/ensure_admin.pg` pins the single assignment, actor evidence,
`system.config` reach, and retry idempotency.

[V339](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V339__account_insert_state.sql) keeps the V201 sender-state
trigger in the user creator's transaction and role. Its initial row is bound
to the new user ID. The migration verifies trigger ownership and preserves the
existing table policies. The mailbox insert trigger retains its separate
worker authority for lifecycle and address state. It accepts only a row
inserted into `public.mailboxes`. The application cannot attach that function
directly. The bootstrap test checks both seeds, the primary address, a
single assignment on retry, and direct write denial.

[V340](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V340__mailbox_lifecycle_trigger_ownership.sql) checks the V199
mailbox update, delete and alias trigger bindings before transferring their
functions to `setjoin_worker`. Each trigger checks its table, name and event
before accessing lifecycle or address rows. Role provisioning keeps these
functions private. Mailbox updates lock the lifecycle row for update. Alias
writes take shared locks in mailbox ID order. Both paths lock before checking
retention or changing claims. A primary rename preserves the prior claim when
the same mailbox keeps that address as an alias. With retention enabled,
metadata edits leave retained claims unchanged and address changes fail.
The [trigger tests](tests/mailbox_lifecycle_triggers.pg) exercise these writes
under FORCE RLS, foreign scope refusal and deletion. Verify both the standard
test loader and the installed non-superuser owner profile.

### Identity shadow observation rail (`dbschema/V174__identity_shadow_observation_rail.sql`)

V174 versions the corrected `identity_upgrade_shadow` reducer into the binary-
embedded forward-migration stream. The gate evaluates the complete set of
completed batches for a source, requires at least seven successes spanning 24
hours from first completion to last completion, and blocks while any batch is
non-terminal. `completedSyncs` remains capped at the documented target of seven.
This replaces the unreachable newest-seven calculation, which could cover only
90 minutes at the default 15-minute connector cadence. The matching reducer is
the canonical steady-state definition; `tests/identity_operations.pg` pins
high-frequency eligibility, the non-terminal fence, and a sub-24-hour refusal.

### Authentication shadow canary (`dbschema/V175__identity_auth_shadow_canary.sql`)

V175 separates the two real observation classes. Directory lifecycle sources
retain the successful-batch rail; authentication-only OIDC/SAML sources use
subject-free legacy-versus-normalized login comparisons aggregated by
source/hour. Per-link evidence pins the exact observed auth-link generation.
Canary admission accepts only an OIDC/SAML source with seven matching real
comparisons spanning 24 hours and no open divergence, stores exact auth-link
and lifecycle generations in `identity_read_cohort`, and composes each member
with its actual lifecycle authority: a directory authority must pass its own
shadow gate; a local authority must retain independent recovery after excluding
the canaried link and have no open critical divergence. The resolver rechecks
all three generations on every login, so link or lifecycle drift immediately
removes cohort admission. Existing pre-V175 cohort rows remain as evidence but
fail closed until a fresh canary enable replaces them.
Tests: `identity_link_entitlement_cutover.pg`, `identity_operations.pg`, and
`authserver/internal/handlers/identity_resolver_test.go`.
V176 completes the OIDC Provider authorization-code hand-off. `oidc_auth_requests` gains `done`, `auth_time`, `acr`, and `amr`; creation leaves `user_id` NULL, the authenticated completion route one-shot binds the exact session subject/context only while `done=FALSE AND user_id IS NULL`, and callback/code consumption require a completed, unexpired row. V177 adds the missing generated-code binding: `SaveAuthCode(request_id, code)` stores only `SHA-256(code)` in the unique nullable `code_hash`, and `AuthRequestByCode` resolves that digest before its one-transaction `FOR UPDATE` + DELETE replay fence. The request ID is never accepted as the bearer code, a completion or code cannot be replaced after binding, and neither same-user replay nor a different authenticated user can overwrite a bound request. The table remains UNLOGGED: a crash safely invalidates in-flight login state rather than making it durable authority. DB-backed test: `authserver/internal/federation/oidc_op_test.go::TestOPStorage_AuthorizationRequestCompletionAndConsume`.

### V336 retirement and migration evidence

Drain writers and reconcile any unfinished host operation before crossing V336.
Under the direct owner session lock, V336 locks the V335 tables and uses the
worker role locally for the full inventory. It refuses unresolved intents
(including `recovery_required`), pending approvals, unlinked approvals still
marked approved, inconsistent identity and foreign workflow references.
It archives terminal intents, events, resolved requests and their policies
as digested row images in `retired_approval_records`. Both live approval
constraints lose `system_upgrade`. V001 `upgrade_history` stays read-only.

The V178 evidence rows are copied and compared under `setjoin_owner` before
the old table is dropped. The new `schema_migration_evidence` retains FORCE RLS
and the original owner policy. The signed V336 row goes into this table
before commit. Neither runtime role can mutate it or call `backup_upgrade_input()`,
and `setjoin_app` has no access; `setjoin_worker` retains read-only `SELECT` on
`schema_migration_evidence` and `upgrade_history_id_seq` so `pg_dump` via
`DB_BACKUP_DSN` can lock and snapshot them without write privileges.
Runtime roles lose direct writes to the identity. The worker can insert sets
and proofs and update set status. The app uses the bounded worker-owned functions.
Reapply `scripts/provision-roles.sql` after loading reducers. It provisions only
`setjoin_owner`, `setjoin_app` and `setjoin_worker`. The migration revokes the
old login's explicit schema grant. Cluster administrators retire its credentials
and role after checking other databases and dependencies.

### Mail platform modernization (`dbschema/V195`–`V208`)

V195–V198 bind immutable migration source objects, transactional checkpoints and
thread-repair continuation, then add folder-membership IMAP UIDs and bounded
UIDVALIDITY repair. V199–V200 own explicit mailbox access/delivery/retention/purge
state, durable effects, exact reconnect proof, tombstones and the fail-closed
retention-domain registry. Lifecycle preview/transition/cancel reducers never use
the compatibility fail-open `admin_can_manage` as standalone authority: they
require a live `users.delete` assignment with target reach (or the explicit active
super-admin arm for an ownerless retained mailbox). V201–V203 own personal Sender Control, shared-mail work,
comments, notifications, aggregate metrics, safe webhooks and stable lease-based
draft sessions; `mail_work` is registered as a lifecycle purge blocker. V204 adds
an exact `source_to_source` identity transition between verified AD/LDAP/SCIM links.
Execution and independently approved rollback preserve the byte-identical mailbox/
address-claim snapshot. V205 adds retained Task/Chat/Drive action links, double
authorization checks, outbox/effect receipts and completion events; only opaque
internal locators cross component boundaries. V206–V208 add versioned IANA-zone
business calendars, immutable policy snapshots, first-response recording,
authorization-first daily digest delivery, bounded collaborator catalogs, and
full-access receipt-backed SLA policy changes. All new feature flags remain OFF.
Focused authority tests:
`migration_source_identity.pg`, `imap_membership_uid.pg`,
`mailbox_lifecycle_retention.pg`, `mailbox_lifecycle_effects.pg`,
`mailbox_purge_worker.pg`, `sender_control_center.pg`, `mail_work.pg`,
`mail_comments.pg`, `mail_work_notifications.pg`, `mail_work_business_time.pg`,
`mail_work_digest_delivery.pg`, `mail_work_internal_actions.pg`, `mail_drafts.pg`, and
`identity_source_rebind.pg`.

### V006 identity entry points

[V006](dbschema/V006__retire_legacy_identity_entries.sql) retires the eleven-argument
`scim_upsert_user` and the one-time V249 `identity_address_overlap_backfill()`
report. Move external writers to [source-bound provisioning](#scim-provisioning).
Finish any outstanding historical reconciliation first. Inspect external and
dynamic callers separately. Neither old entry point is available after upgrade.

An installed V005 requires the current SCIM writer, `provision_account` and
`resolve_identity`, even when a predecessor is already absent. A fresh V001
supplies the report before reducer replay. V006 removes it without running it.
Claims, admission triggers, forced RLS, existing quarantine facts and explicit
operator release remain in force. An ambiguous or quarantined address still
resolves to nobody. Reconcile unexpected signatures, grants, bodies, default
expressions or dependencies before retrying. Stored references include comments.
Only the two historical comments in the verified provisioning body are expected.
See the [rollback tests](../server/bins/mailctl/DOX.md#direct-database-commands-354).

### V005 retired entry points

[V005](dbschema/V005__retire_legacy_adapters.sql) removes the six-argument
`migration_checkpoint_commit`, `offline_device_opt_in` and
`backfill_scheduled_actions()`. Upgrade callers first. V001 supplies the
backfill before fresh reducer replay. V005 never runs it, changes tags or
schedules a send. An installed V004 needs both current writers, even when
one or more obsolete functions are already absent. Reconcile deviations in
the signatures, function bodies, authority, grants or dependencies before
retrying. The stored caller check can reject a comment. Check external
callers and dynamic SQL separately. See the [upgrade tests](../server/bins/mailctl/DOX.md#direct-database-commands-354).

R3 checkpoint publication uses
`migration_checkpoint_commit_v2(job, durable_scope, legacy_scope, kind, value,
generation, count)`. V2 validates provider cursor shape, generation-fences the
write, and under one `migration_jobs` row lock publishes one fully applied closed
page and the `resume_cursor` projection that recovery reads. EWS uses a
stable folder ID for the durable scope and the display name for its delta
key. IMAP accepts both `uid` and `lastUID`. M365 keeps its category scope.
See [source identity checks](tests/migration_source_identity.pg).

### Connectivity-aware sync E1 (`dbschema/V209`–`V210`)

V209 adds the default-OFF `feature.connectivity_aware_sync` key, additive policy
and per-device QoS preferences, and closed enums for automatic-network and
attachment-prefetch admission. V210 is the generated finite-registry projection;
seed-before-projection ordering is required. `offline_effective_policy_snapshot`
is the single full resolver. `offline_effective_policy` preserves the exact legacy
five-key JSON while either feature flag is OFF; `offline_sync_policy_preview`
authorizes the live actor before resolving any requested mailbox/device.
`offline_policy_set` still preserves the V209 fields when calling
`offline_policy_set_v2`. Use `offline_device_set_preferences` for all
per-device writes. It checks the device against the user resolved through
`account_scope`. See [policy checks](tests/connectivity_aware_sync.pg)
and [owner and window checks](tests/offline_device_opt_in.pg).

**R4 durable webhook publication (V211–V212, DEFAULT OFF).** V211 adds the
fail-closed `webhook_subscriptions.scope` (`self` for every old row) and the
worker-only publication fact ledger. Facts carry stable event/type/source,
approved payload, explicit `user|mailbox` audience, reducer-derived subject
keys, lease/attempt/backoff/retention state, and never endpoint URL or secret.
`webhook_user_deleted_publish` and `webhook_user_changed_publish` own the three
user events with exact `{user_id}` durable payloads. Migration complete/fail and
startup recovery call `webhook_migration_terminal_publish` inside
`migration_orchestrate`/`migration_recover_stuck`; exact `{job_id}` facts use a
mailbox audience only when its user ownership is reducer-proven, else user.
Claim/fan-out/complete/prune are least-granted worker-owned reducers;
claim/prune use bounded `FOR UPDATE SKIP LOCKED`, fan-out matches current active
subscriptions in SQL and replays through `(subscription_id,event_id)`. V212 is
the generator-owned registry projection; the flag remains OFF. Proof:
`webhook_delivery_claim`/`webhook_delivery_complete` additionally lease only
fixed-executor capacity, recheck active/retry/max-attempt policy, and fence every
settlement by lease owner. V335 binds the immutable envelope to a stable
subscription and event ID. A 2xx writes a single dispatch receipt with
an opaque payload digest. A missing or different digest rejects replay.
Concurrent producers recheck the winning row under the unique key lock.
Only new deliveries count toward fan-out. A conflict aborts the whole fan-out. Only `urn:setjoin:mailwork` may
regenerate the top-level time. Circuit-open outcomes persist a future retry.
The third bounded group uses worker-only `smtp_inbound_deliver` and
`smtp_submission_send` wrappers plus `webhook_mail_committed_publish`. The helper
derives subject user/mailbox from the committed message, suppresses ownerless
mailboxes, requires Sent state for `mail.sent`, and keeps exact envelope
`{from,to}` payloads with deterministic per-recipient IDs. Local `send→deliver`,
system/vacation/NDR/health/startup, held/denied and distribution-group recursion
publish zero; approved replay and scheduled fire publish exactly once. The tenant
app credential cannot execute the helper or wrappers. Proof:
`tests/webhook_publication_outbox.pg`, `tests/webhook_delivery_admission.pg`,
`tests/webhook_persistent_events.pg`, `tests/webhook_mail_facts.pg`,
`tests/mail_external_approval.pg`, `tests/scheduled_action_send.pg`, and
`tests/jmap_email_submission.pg`
(rollback, crash lease, cross-user, exact payload, migration terminal recovery,
revocation, scope, replay, 10k no-starvation delivery admission, grants and prune).

**Exchange replacement V1A (V213–V219, DEFAULT OFF).** V213–V218 add the
canonical registry projection, domain-scoped projects, generation-fenced runs,
probe/evidence/decision/claim/publication/receipt/artifact/deletion state, seven
permissions, FORCE RLS and request idempotency. V219 immutably carries the new
permission family into `sod_exclusion_guard()` for both upgrades and fresh
installs instead of rewriting the already-applied V100. Every mutation is one
`exchange_assessment_*` reducer: authorization precedes existence disclosure;
leases and generations fence writers; the claim resolver combines probe state,
decision, current support-cell evidence and registry claim ceilings; signed
publication/deletion reducers atomically bind receipts, encrypted artifact metadata,
audit and notify. Active-store deletion leaves tombstones and
`backup_expiry_pending` until an independent backup-expiry attestation exists.
Focused pgTAP lives in `exchange_replacement_schema.pg` and the three
`exchange_assessment_*.pg` files.

### Exchange assessment V022

V022 updates registry v1 in place. The registry guard compares each version
with its last seed in numeric migration order. `EXSE-CU1-ONPREM` remains
unassessed with no admitted builds. Existing runs retain their bound digest.
The [four worker-owned reducers](reducers/README.md#exchange-assessment-v022)
use one statement timestamp each. Resolution treats an invalid stored mapping
or expiry as stale even for pending and rejected decisions. Both publication
paths recheck every decision under the authorized run lock and reject invalid
expiry with `BZ320` even when the snapshot generation still matches.

### Office foundation and Drive History (V220–V221 plus V223 registry compatibility)

V220 adds six FORCE-RLS Office control/receipt tables, file-history indexing,
`office.view`/`office.manage`, and three initially default-OFF flags. `office_*` reducers
own provider choices, launch/cohort fencing, opaque WOPI locks, idempotent save
receipts, provider policy, preferences and callback projections. A lock retains
its SHA-256 comparison value plus the raw opaque value required by WOPI conflict
responses; direct RLS reads of the lock table are deny-all and only reducers may
return the current value to an authenticated, current launch. Accepted saves
delegate to `drive_file_put_version`; stale bases create ordinary Drive branches
and never move Main. `drive_file_history_query` is the current permission-filtered
direct projection over immutable versions, branches, audit, change events and Office receipts. See [V016 history visibility](#drive-version-checkouts).
V221 is the generated feature-registry projection for those flags. pgTAP:
`tests/office_foundation.pg` (RLS, launch, lock, replay, revoke, stale branch,
history). Provider configuration stores only non-secret HTTPS discovery/editor/
public-WOPI endpoints; production callbacks require proof-key validation.
V311 retired the former V223 legacy key `device_telemetry`. Registered keys and unknown observe-mode compatibility keys use dotted lowercase segments.

V312 adds `switch_sidecar_observations`, a four-row worker-only projection with FORCE RLS. `admin_switch_readiness()` returns status only and combines recent worker observations with current-generation Office health. The core audit in `feature_toggle_set` and the dedicated SoD reducer captures this server snapshot inside the switch transaction.

### Conditional Access reachability serialization (V222)

V222 checks administrator reachability separately for each policy.
`ca_reachability_fence()` reuses V172's fixed
`admin_authority_fence` key, so CA policy validation, role assignments,
break-glass configuration, user-group exclusions, and user enabled/delete
mutations share one lock domain. BEFORE-statement triggers acquire the fence;
`DEFERRABLE INITIALLY DEFERRED` constraint triggers revalidate every nondeleted
`on`+`global` policy against the transaction's final graph, permitting safe
remove-then-add replacements while rejecting an unsafe commit with BZ080. A
durable escape principal must be enabled and hold a permanent, non-JIT assignment
(`expires_at IS NULL`, `eligible=FALSE`); finite expiry and activation windows can
lapse without a write and therefore never satisfy the last-admin floor. Before
recording V222, the migration runs the same complete revalidator; an unsafe
preexisting active policy fails upgrade atomically with BZ080. Remediation is to
turn that policy off or establish an enabled permanent non-JIT escape admin, then
retry the idempotent migration.

In V036, only the worker can call `ca_lockout_guard` directly at runtime.
The guard checks the effective role before taking the authority lock.
A caller without `BYPASSRLS` or superuser status gets `42501` even with
a stray execution grant. Inherited worker privileges alone do not grant
row visibility. Each global `on` policy containing `block` or
`step_up` needs a qualifying administrator in `exclude_users`, an excluded
user group or `ca_break_glass_user_ids`. The guard matches `exclude_groups`
against `user_group_members.group_id`.
Different policies can have different qualifying administrators.

The schema owner can execute the private, worker-owned `SECURITY DEFINER`
function `ca_revalidate_active_lockout_policies()`. It takes no arguments.
This lets [deferred triggers](tests/ca_reachability_serialization.pg) check
all users and memberships under forced RLS even after an application write.
Both functions pin `search_path` to `pg_catalog, public, pg_temp` and deny
direct execution to `PUBLIC` and `setjoin_app`.

### Office managed delivery, toggle projection, and pre-release admission (V223–V227)

V223 registers the legacy feature key; V224 adds the initially default-OFF managed Office
delivery tables and permissions; V225 adds operation leases/heartbeat/recovery and
revision-bound qualification; V226 refreshes the generated feature-toggle registry
projection. V227 explicitly enables Drive, Drive History, browser editing, desktop
local-open and managed delivery for the pre-release product, while compiled missing-row
fallbacks remain fail closed. It also adds the root-controlled
`office.insecure_test_transport` seam; reducers restrict it to loopback/host-gateway
URLs. Office lifecycle,
admission, atomic install commit and recovery remain
reducer-authoritative and are pinned by `tests/office_delivery_control.pg` and
`tests/office_foundation.pg`. V314 removes the former split revision writer and direct
provider policy setter. `office_app_install_commit` records the revision atomically, and
provider activation requires `office_provider_qualify` and `office_provider_activate`.

The single-node installer also seeds `system_config['authserver.public_url']`
to `https://$HOSTNAME` with `ON CONFLICT DO NOTHING`: invitation links use the
public gateway origin while `AUTHSERVER_URL` stays loopback-only. Re-runs
preserve an operator override. `scripts/deploy/ga-fresh-install-smoke.sh` asserts both
this row and the governed bootstrap assignment before treating login as green.

Tests: `tests/identity_connector_pipeline.pg`, `identity_source_management.pg`, `identity_match_decisions.pg`, `identity_operations.pg`, `identity_auth_transition.pg`, `identity_transition_protocol.pg`, `rls_identity_model.pg`, `identity_link_entitlement_cutover.pg`, `identity_source_link_schema.pg`, `identity_source_link_behavior.pg`, and `provision_account.pg`. `identity_source_management.pg` pins source mutation idempotency/CAS, explicit lifecycle, encrypted-only rotation, accepted-batch drain after pause, terminal retirement, and all three feature flags remaining OFF. `identity_match_decisions.pg` pins redacted candidate replay, hard link/create, soft/protected refusal, defer/final history, exact idempotency, People no-oracle reads, append-only ownership, and all three flags OFF. `identity_operations.pg` pins RLS/ownership, stable preflight, idempotent jobs, per-person batch settlement, diagnostic lifecycle, redaction, shadow, and non-destructive retirement. `identity_transition_protocol.pg` pins every legal state edge, terminal-state closure, five-minute one-use elevations, independent protected approval, exact effect retry, rollback, domain-scoped read, and the metrics action index. Hard-delete SCIM tokens are refused with 409 for normalized identities; use a transition so the subject tombstone and audit history survive.

#### Guest invitation expiry

[Guest provisioning and invitation issuance](reducers/rust_guest_invite.sql)
use fixed 24-hour periods for profile and invitation lifetimes, including across
daylight saving changes. [V331](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V331__guest_invite_expiry.sql) installs
both calculations on upgrade. An out-of-range lifetime aborts the transaction
before replacing a pending invitation. [Guest lifecycle tests](tests/guest_invite_flow.pg)
cover overflow and the guest account expiry ceiling.

`guest_invite_create` validates guest/host/creator attribution and the global fail-closed domain allowlist, computes `LEAST(requested_expiry, guest_accounts.expires_at)`, rejects a non-future effective expiry before changing the prior invite, marks any live prior row `superseded`, returns the exact replacement `bigint` id, and emits invite-correlated create/supersede audit acts. `guest_invite_revoke(actor,guest,expected_invite_id)` locks guest→user→invite, returns `revoked|not_found|stale`, repeats administrative scope in the mutation, and never revokes a replacement the caller did not inspect. The old host-domain-wide `guest_invite_list` DEFINER function is deliberately dropped; the scoped admin endpoint owns bounded history and creator redaction. Disabling a guest atomically expires elapsed links and revokes a remaining live link before completing the lifecycle transition.

**Invite minting is not lifecycle authority.** New password-less guest provisioning creates `guest_accounts.status='invited'` with `users.enabled=FALSE`. `guest_invite_create` accepts only that already-invited/disabled identity shape, tombstones the prior pending digest, and mints the replacement; active, disabled-lifecycle, expired, or legacy invited-but-enabled rows raise BZ162 without mutation. Existing-account recovery must first enter `guest_set_status(...,'reinvite')`. Acceptance remains the only transition from invited/disabled to active/enabled.

**G1 member approval consumer (Task 7).** `guest_invite_request_create` normalizes
and validates the invited address, rejects member collisions and disallowed
domains before creating a safe evidence-only `guest.invite` approval payload,
then routes through the shared match→resolve→create engine. No policy or a skip
terminal returns NULL without a request. `guest_invite_approval_decide` rechecks
`feature.guest_accounts` fail-closed (missing/OFF → BZ223 with the whole decision
rolled back) and rechecks the domain allowlist before approved-only
`provision_account`; reject returns nullable guest fields and provisions nothing.
Both reducers are SECURITY DEFINER + `setjoin_worker`-owned. The gateway mints
the token and calls `guest_invite_create` in the same worker transaction as the
approved decision, then commits before mail. `effective_capabilities` exposes
`features.guest_accounts` and the effective AND `features.guest_invite`, with
missing toggle rows defaulting false.

**G2 profile foundation.** V145 adds FORCE-RLS `guest_profiles`, the
RESTRICT `guest_accounts.profile_id` assignment FK, nullable per-membership
`can_post`/`history_floor_seq`, and expands `user_app_entitlements.app` to the
seven fixed app ids (`mail`, `calendar`, `contacts`, `tasks`, `chat`, `drive`,
`meet`). `guest_profile_{list,get,set,delete,apply}` are the worker-owned
SECURITY DEFINER authority. Because profiles are domain-wide policy objects,
list/get/set/delete and `guest_profile_domain_list` require one live,
**unscoped** (`admin_role_assignments.scope_type IS NULL`) assignment that both
carries `guests.view`/`guests.manage` and covers the host domain; OU/set-scoped
operators cannot enumerate or mutate profiles. `guest_admin_has_domain_permission`
single-homes that same-assignment predicate, preventing permission from one
assignment composing with reach from another. Apply is target-scoped instead:
`guest_admin_can_reach_with_permission` permits OU/set narrowing only when that
same live assignment carries `guests.manage`, covers the guest's immutable host
domain, and reaches the guest. Apply writes all seven derived entitlements and
live `can_post`, and history floors never move after member-add.
`guest_profile_domain_list` exposes only qualifying local domains for the
guests-scoped admin picker. Create locks that qualifying local domain `FOR SHARE`
and repeats existence/local/authority in the INSERT; a concurrent local-status
flip either wins first (BZ170) or waits behind the committed create. A missing/non-local/out-of-scope
domain is uniform BZ170, while case-insensitive create/update name collisions
are classified BZ224 instead of leaking raw unique/FK failures. Predicate-bearing
profile INSERT/UPDATE/DELETE statements refuse zero-row races as BZ170 rather
than returning/auditing false success. Profile CRUD writes
`guest.profile_{create,update,delete}` core audit against target type
`guest_profile` with before/after policy. `guest.profile_set` remains the
assignment audit and fires only when the profile id truly changes, so a policy
edit's cascade does not manufacture assignment transitions. Profile-derived writers use one profile→guest lock order:
`guest_profile_apply` locks and reads a non-NULL profile `FOR SHARE` before it
locks the guest, while set/delete take the profile `FOR UPDATE`; an apply cannot
carry a pre-update snapshot past an edit, and set's same-profile reapply takes
the same order. Invite creation calls `guest_profile_invite_snapshot` in the
same transaction as default derivation, provisioning, and apply; its retained
profile `FOR SHARE` forces a concurrent edit wholly before or after the invite.
`guest_require_grantable`'s guest-row share lock plus
`guest_chat_policy_snapshot` makes member-add serialize with profile updates.
`chat_dm_open` runs that snapshot for every founding membership: guests always
store explicit `can_post`/join-history policy (including restrictive FALSE),
while member rows preserve NULL/NULL inheritance. A guest caller is itself
locked through `guest_require_grantable` before DM policy evaluation or any
founding insert, so disable/profile updates serialize with guest-initiated DM
creation just as they do with member-add.
G2 enforcement lives at the existing chat chokes: `chat_message_send` raises
BZ220 on explicit `can_post=FALSE` and on a guest's pre-V145 `can_post=NULL`
before any send-side write, while only a non-guest NULL keeps legacy member
behavior; `guest_dm_policy_allows` permits a guest-initiated DM
only to one enabled local non-guest who shares an ordinary channel, with every
deny staying BZ215. `guest_active_preview(actor,channel,email)` is the RLS-safe
exact-email lookup and owns the channel owner/admin check plus host-domain
derivation before touching the target email. V315 removes the former caller-supplied-domain
overload. The
`chat_guest_preview` wrapper shapes its result; missing, inactive,
member-account, and foreign-host targets all return `inviteRequired`.

Every member-facing message reader applies the immutable membership floor as
both `seq > COALESCE(history_floor_seq,0)` and, when a floor exists,
`created_at >= joined_at`. The timestamp belt matters because pin/edit/delete
re-stamp an old message's seq. V145 changes only `chat_messages.created_at`'s
default to insertion-time `clock_timestamp()` (V119 remains frozen), so a send
transaction begun before the join but inserting afterward is not falsely
classified as pre-join. All production message writers use that default.
Parents, replies, pins, saves, unread/mention metadata, my-threads, and reader
watermarks follow the same wall. ID-targeted send-parent, edit, delete,
reaction, pin, fresh-save, and poll vote/close/results checks apply it before
mutation; unsave stays ungated so a stale personal bookmark remains
dismissable. A hidden thread parent and a nonexistent id both raise BZ165;
edit/delete resolve hidden/absent parity before archived-channel BZ171 while
retaining ownership/current-membership in the final mutation predicate.
`chat_messages_since` returns a post-floor reply to a hidden
parent as a detached row (`parentMessageId:null`, `parentUnavailable:true`),
which preserves parent/thread secrecy. Since a visible member may also
edit/delete a pre-floor row after join (new seq, still-hidden creation time),
the gateway pairs the unchanged array body with an additive
`X-Setjoin-Chat-Cursor` channel high-water mark from the same MVCC snapshot.
Webmail persists that cursor independently of rows, so an empty hidden replay
cannot stall/refetch forever. Webmail serializes request issuance and response
application through one promise queue per channel, so PostgreSQL snapshot order
is the same total order as client application; invocation generations and seq
alone cannot safely order HTTP/2-scheduled, same-seq reaction snapshots. The three
guest-allowlisted Drive attachment reads apply the same floor to chunk HEAD
possession proof, exact node metadata, and version content.
eDiscovery and worker/compliance readers deliberately do not. The exact
21-entry reader/mutation/Drive set and its stable `GUEST_HISTORY_FLOOR` markers
are guarded by `scripts/guards/check-guest-history-readers.sh` plus its mutation
self-test.
`guest_set_status` is also the G2a lifecycle reducer authority: its locked
entry independently requires a live persisted `guests.manage` assignment
before any target lookup or mutation; its locked `guest_accounts` read and
mutating statements repeat `guest_admin_can_reach_with_permission`. Thus
permission, immutable host-domain reach, and optional OU/set reach must come
from the same active assignment; missing/out-of-scope targets share BZ170
before any guest/user/token/membership mutation. `enable` accepts only a
`disabled` source; `extend` accepts `active`/`disabled`/`expired` plus a future
expiry (including active-with-elapsed-expiry renewal), and both reject `invited`. Disable visits memberships in `channel_id`
order and emits compliance evidence/push only after an actual DELETE. The G2a
conversation contract adds a non-persisted `hasExternalMembers` boolean to
every `chat_conversation_list` object from active, unexpired guest membership.
Invalid source transitions and elapsed expiry raise classified BZ162 before any
lifecycle mutation.

**G2 entitlement enforcement.** `check_user_app_entitlement` is the mailbox-less
authority: member missing rows retain default allow, guest missing rows deny,
all results intersect the global app toggle, and guest results additionally
intersect `feature.guest_accounts` (missing/OFF denies without changing member
results). The old mailbox-keyed helper
is a compatibility wrapper only. Both helpers are worker-owned SECURITY DEFINER
functions with pinned search paths and runtime-role-only EXECUTE grants. Direct guest writes through
`set_app_entitlement` raise BZ226; profile apply remains the sole writer.

**G3 Meet enforcement.** `guest_profile_flag(user_id, flag)` is the worker-owned,
RLS-safe fail-closed policy lookup for `allow_meet_create`, `allow_meet_host`,
and `allow_download`. `meeting_guest_join_allowed` is the token-authority scope
(owner, current bound-channel member, or admitted authenticated knock), while
`meeting_guest_read_allowed` additionally accepts the caller's participant or
knock record for numeric projection. Exact slug resolution is prejoin-only and
does not flow into the token predicate. The active-account + derived-Meet-
entitlement belts repeat on join, authenticated knock creation/poll, breakout
re-mint, create, and guest role changes. Grant JSON carries reducer-authored
`external`; Go only signs/translates it. Disable expires authenticated Meet requests and marks retained guest
participants left+banned so enable cannot resurrect authorization; live SFU
eviction remains G5. Anonymous lobby guests and BZ199 are unchanged.

**G4 Drive tiers.** `drive_member_role` and the Go UNION mirror cap the Chat-
derived arm at `viewer` for guests while preserving member owner/admin roles.
The meeting-attendance arm remains membership-derived independently of download
policy so view-only guests can resolve recording previews. The worker-owned
`drive_content_download_require(user_id)` is a member no-op and, for guests,
rechecks active/unexpired status, derived Drive entitlement, and fail-closed
`allow_download`; denial is constant-shaped BZ215 before version lookup. Preview
authority stays membership-scoped and inherits Chat attachment liveness/history
floor revocation. No guest may receive an explicit Drive membership row or
upload attachment bytes: `drive_chunk_upload_require` rejects guest accounts
independently of their derived role, then enforces editor-or-manager for
members. It is called before staging and again inside the locked
promote/register transaction, so a guest denial is BZ140 without leaving an
unclaimable canonical object. `FOR SHARE` pins the classification-derived scope
through commit; `drive_chunk_register` takes the same per-chunk advisory lock as
the Go producer/GC/inventory and removes a stale GC queue row when refreshing a
claim. The independent guest check preserves
the locked meeting host→manager mapping without turning it into an upload rail.

**G5 lifecycle ownership.** V146 adds FORCE-RLS, policy-free
`guest_live_eviction_intents`, an exact LiveKit room/identity outbox retained
through the maximum 4h grant lifetime plus 5m, and widens Conditional Access
policy/template scope checks with targetless `guests`. `guest_set_status` keeps
all lifecycle authority: the sole null-actor path is `expire` on an already-due
active guest; disable/expiry atomically align `guest_accounts` and
`users.enabled`, revoke refresh tokens and all sessions, snapshot the identity
against every parent/breakout room of each ongoing meeting it participated in,
and audit. `guest_set_status` takes `admin_authority_fence` before its guest/user
lock, `guest_expire_due` takes it before claiming due rows, and
`provision_account` takes it before resolving an existing identity. Handler
prelocks follow the same advisory-first order, so guest lifecycle versus
reprovision cannot invert the V222 `users.enabled` trigger order. `meeting_join`, admitted `meeting_join_request_poll`, and
`meeting_breakout_join` take `guest_require_grantable`'s lifecycle share lock
before returning a token, so no grant races beyond the snapshot. Disable then
removes Chat grants and closes/bans Meet rows;
expiry freezes grants for later extension. `guest_expire_due` uses stable order
and `FOR UPDATE SKIP LOCKED`. `guest_admin_can_transfer_to` requires one live
`guests.manage` assignment to cover both principals; `guest_transfer` uses
the lifecycle-compatible guest-account-first lock order and atomically moves sponsorship plus mutable Chat/Drive owner
authority while preserving authorship and audit attribution. Provisioning sets
the inviter as the initial sponsor without overwriting a later transfer.

**G6 credential recovery.** V147 widens the durable eviction action constraint
for `reinvite`. The explicit `guest_set_status(...,'reinvite')` path takes the
guest→user lock order, requires one live scoped `guests.manage` assignment,
preserves identity/profile/sponsor/grants, freezes the user at invited/disabled,
revokes OAuth and web sessions, snapshots exact stable `u:<user_id>` SFU
targets, and audits in the same transaction as replacement digest creation.
Due expiry requires a supplied future replacement; any SSO linkage fails
closed. `guest_require_meet_ready` rejects while an incomplete recovery intent
exists, and join, admitted-poll, and breakout token paths all invoke it after
the lifecycle share lock. Web collaboration can resume on invite acceptance;
Meet resumes only after the 4h5m stale-token eviction horizon completes.

**G2d lifecycle serialization gate.** `guest_require_grantable`'s `FOR SHARE`
and `guest_set_status(...,'disable')`'s `FOR UPDATE` are live-proven with two
independent sessions in both commit orders. A committed grant is removed by the
following disable; a committed disable makes the waiting grant raise BZ219.
Neither order can leave `chat_channel_members` residue. The full tracer also
pins expire as retain-and-block, extend as restore-in-place, disable/enable as
a clean slate, and re-invite as reuse of the original guest user id.

### Bootstrap & admin

- **`ensure_default_admin()`** (`reducers/ensure_admin.sql`) — local-only first-admin creation (email, password_hash, domain, primary mailbox, and a self-attributed governed built-in Super Admin assignment). Worker-owned `SECURITY DEFINER` with pinned `search_path`, executable only by `setjoin_owner` (and superuser). Takes the transaction-scoped bootstrap advisory lock and atomically refuses when any user already exists. `users.is_local_admin` remains a local-auth marker, never the authorization grant. Called by `mailctl bootstrap-admin`; never exposed by public setup HTTP and NOT called at startup.

### Import/export

- **`import_message()`** (`reducers/import_export.sql`) — imports a message into a target mailbox tag (IMAP/EWS/M365 migration, ICS/VCF import path); quota check; thread-ID computation; IMAP UID assignment. **No per-row ownership guard:** this is an admin op on the BYPASSRLS worker pool that writes ANY mailbox by design; authz is the route's `requireUsersCreate` perm. (The vestigial `p_user_id` param is never passed by either caller; a prior `IF p_user_id IS NOT NULL` guard was dead code and has been removed — a guard that reads as protective but never fires is worse than none.)

### Shared utilities

- **`compute_thread_id()`** — stable thread_id from References/In-Reply-To chain. `reducers/utils.sql`.
- **`check_quota()`** — advisory quota headroom check (`FOR UPDATE` serialized). `reducers/utils.sql`.
- **`next_imap_uid()`** — legacy folder-based IMAP UID. `reducers/utils.sql`.
- **`trace()`** — appends to `message_trace` table (partitioned). `reducers/utils.sql`.
- **`bump_email_state()`** — atomic `jmap_email_state` increment. `reducers/utils.sql`. **Low-level primitive** — callers must not invoke it directly for message/tag-visibility changes; call `notify_state_change()` (below) instead.
- **`adjust_folder_counters()` — REMOVED (V077).** It maintained the dead `folders.total_count/unread_count/size_bytes` columns (never read — JMAP/IMAP use `tags.*_count`) and, via its only caller `enforce_retention`, was fed `messages.folder_id` (a legacy tag-id mirror), so its live `mailboxes.used_bytes`/state bump silently misfired. `enforce_retention` now frees `used_bytes` + bumps JMAP state directly by `mailbox_id` (journal-only `'resync'` via `append_email_change` — no push, a bulk cron path); tag counters are maintained by the `message_tags` counter trigger.

### Single-owner state-bump + push (`notify_state_change`)

**Load-bearing rule:** `notify_state_change(p_mailbox_id BIGINT, p_tag_id BIGINT, p_message_id BIGINT DEFAULT NULL, p_op TEXT DEFAULT NULL) RETURNS BIGINT` (`reducers/notify_state_change.sql`, `-- deps: bump_email_state, bump_tag_mailbox_state, app_notify, append_email_change`) is the **single owner** of the "a thing changed → bump the right JMAP state channels → push" side-effect. Every mutating reducer that changes message or tag visibility **MUST** call it instead of open-coding `bump_email_state` / `bump_tag_mailbox_state` / inline `UPDATE … jmap_email_state` / `pg_notify`.

- **Behaviour:** always bumps `mailboxes.jmap_email_state` (returns the new value); bumps `mailboxes.jmap_tag_state` **only** when `p_tag_id` is non-NULL (a specific tag's membership changed); then `pg_notify` on the canonical channel. Raises `BZ034` (`missing_mailbox`) if `p_mailbox_id` is NULL. **Offline #3 journal threading:** after bumping, calls `append_email_change(p_mailbox_id, v_email_state, p_message_id, p_op)`. When `p_message_id + p_op` are non-NULL (id-bearing callers: `deliver`, `send`, `jmap_email_set_*`, `transition_message_location`): emits a PRECISE `(message_id, op)` row (op ∈ `'created'|'updated'|'destroyed'`). When both NULL (tag-only bumps, bulk ops, callers that pass no id): emits a coarse `'resync'` sentinel row — the client on sinceState before this state_seq will get BZ011 → fall back to `syncWindow`.
- **Channel decision (canonical):** push channel is `tag:{mailbox_id}`; payload `{event:'state_change', tag_id, state}`. The Go WS handler (`internal/ws/handler.go`) and IMAP handler (`internal/imap/imap.go`) both subscribe to `tag:{mailbox_id}` and read only the presence of `state` from the payload (they re-read state tokens from the DB), so the uniform payload is sufficient and extra fields (e.g. the old `thread_id` on `deliver`) are unused. The legacy `mailbox:{id}` channel is **retired** — nothing ever subscribed to it (see the NOTIFY channel contract below).
- **Trigger boundary (do not cross):** per-tag `tags.jmap_state` + the `total_count`/`unread_count`/`size_bytes` counters stay owned by the `schema/030_message_tags.sql` counter trigger. `notify_state_change` bumps only the **mailbox-level** `jmap_email_state` (always) and `jmap_tag_state` (when `p_tag_id` non-NULL); it never touches `tags.jmap_state`, which would double-count the per-tag token.
- **No double-bump invariant:** a single logical mutation results in exactly one `jmap_email_state` increment and at most one `jmap_tag_state` increment. A caller adopting `notify_state_change` removes its own bump/notify lines.
- **Migrated callers:** `send`, `deliver` (`deliver_group_vacation.sql`), `apply_action` (`rule_engine.sql`), `message_snooze`, `jmap_email_submission_set`, and the **Email/set write paths** `jmap_email_set_create`/`_set_update`/`_set_destroy`/`recover`/`purge` (`jmap_email.sql`, `-- deps: … notify_state_change`). Each `Email/set` site calls `v_new_state := notify_state_change(p_mailbox_id, NULL)` for its single email-state bump + push; it returns the new state used as the JMAP `newState`. The submission wrapper is special: it loops over submissions that each already bump (via `send()`'s `notify_state_change`, or its own `notify_state_change` in the scheduled branch), so the wrapper **reads** the authoritative `jmap_email_state` for the JMAP `newState`/`oldState` instead of re-bumping.
- **Location-move seam (`transition_message_location`) is the front door for the bump too.** Every `location` exclusive-group move now routes through `transition_message_location` (which does the swap via the `set_message_location` primitive + the single `notify_state_change`), so a location change can't open-code its own bump. Its `p_notify` (DEFAULT TRUE) lets a caller that already emits ONE push for the whole operation suppress the per-swap push (no double bump): `jmap_email` destroy/recover (batch loop, one end-of-call `notify_state_change(mailbox, NULL)`), `send` DLP quarantine (send's single Sent-tag notify), `recall` (its bespoke `'recalled'` push). `rule_engine` move_to/delete pass the default (the seam IS their notify — consolidating the old set+notify pair). `p_added_by` threads the message_tags provenance ('rule'/'dlp'/'recall'/…) so the move is observable as before.
- **Out of scope (still open-coded, by design):** `import_message`. `recall_message` now routes its move-to-Trash through `transition_message_location` (with `p_notify=FALSE`) but **keeps its own bespoke `'recalled'` push** on `tag:{mailbox_id}` (richer than a plain `state_change` — it carries the stub id, with `state` in the payload). `jmap_mailbox_set_update` keeps its own `jmap_mailbox_state` bump but now pushes on `tag:{mailbox_id}` (the channel the consumer subscribes to). Calendar/contact use their own `calendar:`/`contact:` NOTIFY channels (below).

### NOTIFY channel contract (producer ↔ consumer)

**The one load-bearing rule:** a reducer emits its push on `<kind>:{mailbox_id}`; a consumer subscribes by resolving `user → primary mailbox id` and listening on `<kind>:{mailbox_id}`. The channel id is **always a `mailbox_id`** (the ADR-003 account-scope currency), never a `users.id` and never an inner object id (calendar id / tag id). `users.id` and `mailboxes.id` are independent `BIGSERIAL` sequences (ADR-003), so a `user_id`-keyed subscription matches **zero** notifications in production — the historical bug that silently broke ALL webmail real-time push (WS handler subscribed to `tag:{user_id}`; producers emit on `tag:{mailbox_id}`).

| Kind | Channel (producer & consumer) | Producers | Consumer (Go) | Consumer dispatch |
|---|---|---|---|---|
| email/tag/mailbox | `tag:{mailbox_id}` | `notify_state_change` (all migrated callers + Email/set), `jmap_mailbox_set_update`, `recall_message`, `bump_reminder_state`/`scheduled_action_remind` (reminder ledger) | `internal/ws/handler.go`, `internal/imap/imap.go` | WS re-reads state tokens by **mailbox id** (`GetStateTokensByMailbox`) and emits a JMAP `StateChange` keyed by **accountId**: `changed: { <accountId>: { Email, Mailbox, Thread } }`. The webmail unwraps the per-account type-map in `websocket.ts` (`unwrapTypeMap`) so consumers read `changes.Email` and re-fetch |
| calendar | `calendar:{mailbox_id}` | **`notify_calendar_state` seam** — `jmap_calendar.sql` set_create/destroy/update, `calendar_itip.sql` `event_send_update`, `calendar_recurrence.sql` all route their `calendars.jmap_state` bump+push through it (owner-mailbox-keyed: `p_mailbox_id` on JMAP, `cal_mailbox_id` on iMIP). Still open-coded (per-EVENT `calendar_events.jmap_state`, not the `calendars` table → outside the seam): `calendar_itip.sql` `rsvp`/`itip_reply`/`itip_cancel` (**`event_id` only — no `calendar_id`**), `calendar_sharing.sql` (owner `c.mailbox_id`) | `internal/ws/handler.go` (subscribes to `calendar:{mailbox_id}`; `classifyBatch` treats `*event*`/`calendar*`/`rsvp`/`itip_reply`/`itip_cancel` **and any `calendar_id`/`event_id`-bearing payload** as a CalendarEvent change) | WS adds `Calendar`/`CalendarEvent` keys to the `StateChange` `changed` map (token = mailbox-wide `MAX(calendars.jmap_state)`); webmail re-fetches on `changes.Calendar \|\| changes.CalendarEvent` |
| contact | `contact:{mailbox_id}` | **`notify_contact_state` seam** — `jmap_contact.sql` (create/update/destroy) + `jmap_contact_group.sql` (via `bump_contact_group_state`, now a thin wrapper) route their `addressbooks.jmap_state` bump+push through it | `internal/ws/handler.go`, `ContactsApp.svelte` | WS subscribes to `contact:{mailbox_id}`; `classifyBatch` treats any `contact_id`-bearing payload as a Contact change (id-presence, Decision F) and adds a `Contact` key to the `StateChange` `changed` map (token = mailbox-wide `MAX(addressbooks.jmap_state)`, `satelliteStateForMailbox`). The webmail's `ContactsApp` `subscribe(['Contact'], …)` re-fetches on `changes.Contact` (D2). |
| task | `task:{mailbox_id}` | **`notify_task_state` seam (PUSH-ONLY)** — `jmap_task.sql` set_create/update/destroy bump the per-row `tasks.jmap_state` (the Task/changes token) on the row, then `PERFORM notify_task_state(p_mailbox_id, 'task_*', v_id)` to push. The seam does NOT re-bump (the per-row bump already advanced the token); it reads `MAX` + pushes via `app_notify`, so `jmap_task.sql` carries no inline `pg_notify` (Check E clean). `notify_task_state.sql` is allowlisted in Check E. | `internal/ws/handler.go`, `TasksApp.svelte` | WS subscribes to `task:{mailbox_id}`; `classifyBatch` treats any `task_id`-bearing payload as a Task change (id-presence, Decision F) and adds a `Task` key (token = mailbox-wide `MAX(tasks.jmap_state)`). The webmail's `TasksApp` `subscribe(['Task'], …)` re-fetches on `changes.Task` (D2). |
| session_revoke | `session_revoke` (fixed, global) | `revoke_user_sessions` reducer (via `app_notify('session_revoke', …)`) — payload `{user_id, scope, not_before, expires_at, jti?, family_id?}`. Not mailbox-keyed: targets a user across all sessions. | gateway `cmd/mailserverd/main.go` applies it to the indexed `SessionDenylist` and process-wide protocol registry; 30 s reconcile is the durable backstop. WS/SSE's best-effort client signal uses the identical scope semantics: all compares `iat<=not_before`, JTI/family match exactly. | Enforcement rows are expiry-bounded; all scope compacts per user, targeted keys compact by identifier, and family revocation also revokes durable family anchors. Failed refresh keeps known revocations and concurrent Apply cannot be overwritten by an older snapshot. |

**StateChange shape (producer ↔ consumer):** the producer emits the JMAP-correct, accountId-keyed envelope `{'@type':'StateChange','changed':{ '<accountId>': { Email, … } }}` (`pushStateChangeBatchLocked`). The webmail consumer **must unwrap one level** to the per-account type map before reading type keys — `websocket.ts`'s `unwrapTypeMap` does this once so `inbox/+page.svelte` (`changes.Email`), `CalendarApp.svelte` (`changes.Calendar || changes.CalendarEvent`), `ContactsApp.svelte` (`changes.Contact`) and `TasksApp.svelte` (`changes.Task`) see the type map, never the accountId wrapper — each via `subscribe([...], cb)` on the always-on hub (`websocket.ts`). Reading the type keys off the outer object is the historical dead-push bug (every type key `undefined`); guarded by `src/lib/jmap/websocket.test.ts`. The calendar/contact/task classification (incl. the iTIP/RSVP `event_id`-only family and the id-presence `contact_id`/`task_id` discrimination) is guarded by `internal/ws/handler_test.go` `TestClassifyBatch`.

**Resolution rule for new consumers:** resolve the channel id with `SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE` (the same query as `parseAccountID` / `GetAccountID` / IMAP `SELECT`). Never `fmt.Sprintf("tag:%d", claims.UserID)`. Regression-guarded by `internal/ws/push_channel_test.go` (DB-gated, divergent-id fixture: asserts the mailbox-keyed channel receives and the user-keyed channel is silent) **and statically by the seam guard** (`scripts/guards/check-account-scope.sh` check F): it fails CI on any `pg_notify('tag:'|'calendar:'|'contact:' || <user-id token>)` in a reducer (case-insensitive — `PG_NOTIFY(` is caught too), and asserts `ws/handler.go` subscribes by the resolved `mailboxID`, never `claims.UserID`. Check E (seam bypass) matches an inline `jmap_*_state` bump (any column) + `pg_notify` on ANY of `mailboxes | calendars | addressbooks | contact_groups | tasks` (Wave 3 broadened the state-TABLE regex beyond `mailboxes` — calendar/contact bumps were previously structurally invisible). Allowlisted seam owners: `notify_state_change.sql`, `notify_calendar_state.sql`, `notify_contact_state.sql`, `notify_task_state.sql` (the PUSH-ONLY task seam — it never bumps, but is allowlisted alongside its siblings for symmetry), plus the self-bumping domains `jmap_mailbox.sql` (mailbox state) and `reminders_actions.sql` (reminder seam). **`scheduled_action_remind.sql` is OFF the allowlist** — it now routes its reminder bump+push through `bump_reminder_state`, so it inline-bumps nothing. Check G matches a person-lookup by `<alias>.email` for ANY alias bound to `users` (not just `u`/`users`). The selftest (`scripts/guards/check-account-scope-selftest.sh`) covers each (A–H + E2/E3/E4/E5/F2/G2/G3 + H2/H-neg); E4/E5 prove the broadened state-TABLE regex fires on inline `UPDATE calendars`/`UPDATE addressbooks` bumps.

**Static seam guard (`scripts/guards/check-account-scope.sh`, wired into `scripts/test.sh`; self-tested by `scripts/guards/check-account-scope-selftest.sh`).** A fast, greppy, comment-stripped guard that fails CI on a NEW bug in any of these classes: **A** `user_id = p_mailbox_id` ownership predicate; **B** a new `p_account_id` parameter; **C** a mailbox id matched against the `users` table; **D** a coincident-id (`mailbox.id == user_id`) pgTAP fixture; **E** an open-coded `UPDATE <mailboxes|calendars|addressbooks|contact_groups|tasks> SET jmap_*_state` + `pg_notify` outside the seam owners (the state-bump seam bypass — broadened in Wave 3 from `mailboxes`-only to all five state-bearing tables, so calendar/contact bumps are no longer invisible); **F** a `pg_notify` channel keyed by a user id + the `ws/handler.go` mailbox-id assertion (above); **G** a `(u|users).email = …` single-address person-lookup in a calendar reducer (must use `resolve_identity` — ADR-004); **H** (POSITIVE — ARCH-006) a reducer that DECLARES the account slot (`p_mailbox_id`/`p_account_id`) but never REFERENCES it in the body (the accept-but-ignore R1 bug — an unused account slot scopes nothing). The self-test injects one deliberate violation per class into a temp tree and asserts each is caught, so a guard that stops firing fails CI before its "clean" verdict is trusted. **Check H is the POSITIVE half that makes the deferred-RLS posture fail-closed-at-CI (ARCH-006); its honest bound is "param-is-USED", not "every-statement-scoped" — the finer per-statement gap stays on the negative A/C checks + review.** Check E permits the seam owners `notify_state_change.sql` / `notify_calendar_state.sql` / `notify_contact_state.sql`, the self-bumping `jmap_mailbox.sql` / `reminders_actions.sql`, and the bump primitives `utils.sql`/`utils_tags.sql` (`scheduled_action_remind.sql` left the allowlist in Wave 3 — it now routes through `bump_reminder_state`).

**Gateway ownership.** Require authenticated ownership predicates and
verify the applicable PostgreSQL policies under `setjoin_app`. The
[table manifest guard](../scripts/guards/check-table-ownership-manifest.sh)
checks classification, domain access and scope. The
[Rust SQL contract guard](../scripts/guards/check-rust-sql-contracts.sh)
checks static catalog coverage and verifies contracts with the assigned
application and worker roles. See [R1–R4](../docs/standards/DATABASE_SECURITY.md).

**Identity-predicate definition guard (`scripts/guards/check-identity-predicate.sh`, wired into `scripts/test.sh`; self-tested by `scripts/guards/check-identity-predicate-selftest.sh`; shared/identity plan 2026-06-18 → Concern B).** The "which person is this address?" matching rule (`users.email` ∪ `aliases.email` ∪ `users.ad_upn`, case-folded, enabled-only) lives in TWO **co-evolving twins** — `reducers/resolve_identity.sql` and `authserver`'s `connector.go:ResolveIdentitySQL` — because their *projection* differs (3 columns vs the full Identity row) but their *predicate* MUST agree (drift = split-brain identity: auth resolves a person the mailserver can't). This is a **definition guard** (compares the rule TEXT, not result-set samples): it extracts the WHERE predicate from each twin, normalizes away the cosmetic differences (`$1`⇄`p_address` → `:ADDR`; the mailboxes alias `m`⇄`mb` → `MB`; whitespace; the reducer-only `IS NOT NULL` null-guard), and asserts the two are EQUAL — failing CI the instant they diverge (a 4th OR branch, a changed case-fold, a different join). The self-test proves both ends: an injected REAL divergence FIRES, while a cosmetic-only difference still PASSES (so it's not a blind string compare). A guard firing on an *intended* rule change is the documented trigger to merge the union into a single `resolvable_identity` view (the plan's view-now fork).

**`app_notify` single-choke-point guard (`scripts/guards/check-app-notify.sh`, wired into `scripts/test.sh`; self-tested by `scripts/guards/check-app-notify-selftest.sh`; plan `2026-06-18-reducer-pg-notify-testable.md`).** `app_notify(p_channel, p_payload)` (`reducers/app_notify.sql`) wraps `pg_notify` so EVERY reactive push in the reducer layer routes through one seam — which (a) makes "did this reducer push?" answerable in one place and (b) lets the test-only `_test_notify_log` side-channel (gated by the `app.capture_notify` GUC, both in `tests/_fixtures.sql`) capture the push so a pgTAP test can assert it fired (its `BEGIN…ROLLBACK` can never observe a real LISTEN). A reducer that calls the built-in `pg_notify` DIRECTLY escapes that capture — the silent-stop-pushing bug class (stale state token after a mutation). The guard FAILS CI on any LIVE (comment-stripped, case-insensitive) `pg_notify(` in `reducers/*.sql` **except** `app_notify.sql` (the wrapper itself). The self-test injects a stray `pg_notify` (proves [N] fires), an uppercase `PG_NOTIFY(`, and a comment-only mention (proves it does NOT false-fire). **Prod-safe by construction:** the GUC defaults OFF (NULL → `pg_notify`-only branch) AND `_test_notify_log` is created only in `_fixtures.sql` (never a migration → absent in prod; even a forced GUC errors on the missing table rather than capturing). The real `pg_notify` is emitted unconditionally on both branches, so behavior is identical to before the seam.

**WS payload note:** the WS push goroutine reads only whether a payload carries `state` (email/tag) or a calendar `event`/`calendar_id` (calendar) — it then re-reads the authoritative tokens from the DB. So a reducer may carry extra fields freely, but **must** include `state` (email/tag changes) or a calendar `event`/`calendar_id` (calendar changes) so the consumer wakes.
- **`validate_input()`** — lightweight JSON schema validator for reducer inputs (required keys + types). `reducers/utils.sql`.

### Schema partitioning & cron jobs

- `messages`, `message_tags` (by `received_at`), `message_trace`, `mailbox_audit_log`, `audit_log`, `auth_attempts`, `login_events` (by `occurred_at`) — monthly RANGE partitioned. Current + next month seeded by baseline/migrations; future partitions created by `create_monthly_partitions()` (catalog-derived — see Schema conventions; boot + the cron 25th task both call it). The audit trio has NO default partition (a missing month hard-fails the insert); `health_check()` monitors the same catalog-derived set.
- `cron_run_log` (`migrations/V031__cron_run_log.sql`) — records cron job execution for auditability.
- `pg_cron` functions (`migrations/V068__cron_functions.sql`) — SQL helpers for scheduling recurring jobs.
- `drain_outbound_hot` moves accepted immediate sends transactionally between two logged queues. See the [V036 upgrade](#v036-upgrade).
- Scheduled Actions (A6, V080) — the cron worker runs `dispatch-scheduled-actions` (`dispatch_scheduled_actions('cron')`) + `scan-due-reminders` (`scan_due_reminders()`); the legacy `process-snoozed`/`process-scheduled`/`process-message-timers` tasks are removed (see `internal/cron/tasks.go`).
- **Bulk-role-jobs retention sweep (P3)** — the cron worker includes a task that deletes `bulk_role_jobs` rows with `status IN ('done','error')` older than 30 days, keeping the table and the `queue_status_normalized` UNION-ALL scan bounded (spec eng-review O3). See `internal/cron/tasks.go`.

### DLP

- **`dlp_check()`** (`reducers/dlp_check.sql`, invoked by `reducers/dlp_check_outbound.sql` & `reducers/send.sql`, V337; historical origin `schema/047_dlp_consolidate.sql`, V075) — evaluates `dlp_policies` (regex arrays, keyword arrays, blocked attachment file types and sizes, priority-ordered, per-domain or global) under a cooperative 500ms `clock_timestamp()` wall-clock budget checked between and after operations (raising `57014` without altering caller `statement_timeout`). Action: `block`, `quarantine`, `notify_admin`, `warn`. `is_pattern = TRUE` rows are migrated legacy patterns.
- `dlp_violations` table — records committed nonblocking matches (`warn`, `quarantine`, `notify_admin`) at dispatch or approval release; blocking verdicts (`BZ005`) roll back the transaction (including before external-send approval hold), and nonblocking matches on held sends defer logging until approval release.
- `dlp_policy_targets` — optional per-mailbox policy targeting.

### Per-user spam model

- `user_spam_model` (`schema/050_spam_model.sql`) — FTRL weight table per user (`model_bytes`), accuracy counters (`fp_count`, `fn_count`, `classified_count`), opt-out flag. Updated by Go trainer listening on `spam_train_notify` channel.

### RBAC

- `schema/045_rbac.sql` — adds `admin_role` column to `users` (`super_admin`, `user_admin`, `read_only`, `auditor`). Migrates existing `is_admin = TRUE` → `super_admin`.
- `migrations/V057__rbac_permissions.sql` / `V058__rbac_seed_data.sql` — 19 permission constants + 6 builtin role groups. Implemented in `shared/permissions/`.

### External sender warnings

- Three per-message columns added by `schema/049_external_sender_flags.sql`: `is_external`, `sender_display_name`, `is_name_spoof`, `is_first_time`. Populated in `deliver()`. JMAP exposes them; webmail renders sender labels/banners and recipient MailTips when both the organization and per-user gates are enabled.

### Storage & DR

- `storage_dr_scans` (`schema/026_storage_dr_scans.sql`) — tracks blob integrity scan results and ref-count drift.
- `backup_runs` (`schema/047_backup_runs.sql`) — manifest-based incremental backup run log.

### Conditional access & MDM

- `migrations/V028__conditional_access.sql` — conditional access policy schema (CA-0a: adds `state` tri-state enum, `exclude_users`/`exclude_groups`, break-glass `system_config` seed, `ca_break_glass_user_ids`).
- `migrations/V029__mdm_schema.sql` — MDM device policy + compliance tables.
- `reducers/ca_policy_upsert.sql` — `ca_policy_upsert(p_actor, p_ip, p_id, p_policy)→JSONB` — CA-0a write: INSERT-or-UPDATE with in-txn `admin_audit_log` write + `PERFORM ca_lockout_guard` + `PERFORM ca_notify_policy_change`. BZ080 (lockout guard), BZ081 (not found).
- `reducers/ca_policy_delete.sql` — `ca_policy_delete(p_actor, p_ip, p_id)→VOID` — CA-0a delete with audit row. BZ081 (not found).
- `reducers/ca_policy_reorder.sql` — `ca_policy_reorder(p_actor, p_ip, p_ids[])→VOID` — reassigns `priority` from the submitted order + audit.
- [ca_lockout_guard.sql](reducers/ca_lockout_guard.sql) defines
  `ca_policy_effective_action` for session control and coverage. It selects
  top-level remediation first, then the first nested grant, then the legacy
  top-level action.
  The immutable `ca_grant_discriminators_valid` accepts canonical `grants[].type`
  and schema-v1 `grants[].action` as exact lowercase aliases. When both appear,
  they must match. Empty, conflicting, unknown or malformed values and nested
  remediation verbs fail before state or scope checks.
  The [guard](#conditional-access-reachability-serialization-v222) checks all
  grants for `block` or `step_up`. Writers take the authority lock before policy row locks.
  `ca_policy_import`, `set_session_control`, `ca_policy_promote` and
  `ca_policy_restore` call `ca_reachability_fence()` before `FOR UPDATE`,
  read the complete current row and call the guard before writing.
  `ca_policy_restore_from_audit` takes the lock before reading the immutable
  snapshot or accessing live policies. `ca_policy_upsert` takes the lock
  through the guard before its update. V036 preserves stored policy rows.
- `reducers/ca_notify_policy_change.sql` — `ca_notify_policy_change(p_reason)→VOID` — single choke point for every CA change notify (calls `app_notify('conditional_access',…)`). BZ079 on empty reason.
- `reducers/ca_break_glass_set.sql` — `ca_break_glass_set(p_actor, p_ip, p_ids[])→VOID` — CA-0a Task 9: writes `system_config.ca_break_glass_user_ids`, appends `admin_audit_log` row (`action='ca_break_glass_set'`), calls `PERFORM ca_notify_policy_change('break_glass_set')` so both servers refresh their break-glass snapshot. Requires at least one ID (22000 on empty array).
- `reducers/ca_template_instantiate.sql` — `ca_template_instantiate(p_slug TEXT, p_admin_id BIGINT)→BIGINT` — CA-1 C2: looks up a `ca_templates` row by slug (BZ084 if absent), INSERTs a new `conditional_access_policies` row born in `report_only` state, sets `created_from_template=p_slug`, merges `exclude_users = distinct(p_admin_id ∪ system ca_break_glass_user_ids)`, resolves `role`-scoped template `scope_target` from role-group NAME→numeric id, writes in-txn `admin_audit_log` row (`action='ca_template_instantiate'`), calls `PERFORM ca_notify_policy_change('ca_template_instantiate')` (F2 choke point). Returns the new policy id.
- `tests/ca_foundation.pg` — pgTAP: CA-0a foundation assertions (schema, V028 seed, tri-state enum, exclude columns, V026 CHECK arms).
- `tests/ca_lockout_guard.pg` — pgTAP: legacy/canonical/matching/conflicting/missing/empty/unknown/malformed discriminator matrix plus on/global/block/step_up and direct/group/break-glass exclusion cases.
- `tests/ca_reachability_serialization.pg` — pgTAP: fence/final-state trigger installation and deferrability, finite-expiry/dormant-JIT/disabled-admin rejection, BZ080 rollback for group/assignment/user/break-glass reachability removal, and safe deferred group replacement.
- `tests/ca_policy_write.pg` — pgTAP: write/audit/F2-notify arms for upsert/delete/reorder.
- `tests/ca_state_migration.pg` — pgTAP: state migration assertions incl. hazard arm.
- `tests/ca_break_glass_set.pg` — pgTAP: 9 assertions for `ca_break_glass_set` (sets value, audit row with before/after_state, fires `ca_notify_policy_change` with `reason=break_glass_set`, second-set captures before_state, empty array → 22000).
- `tests/ca_template_instantiate.pg` — pgTAP: 14 assertions for `ca_template_instantiate` (born report_only; created_from_template set; author in exclude_users; break-glass id in exclude_users; audit row; F2 notify; conditions copied; role scope_target resolved by name; mfa-for-admins; unknown slug → BZ084; deleted_at NULL at birth; reason key in payload).
- **V035 — `cae_runtime_core`** (CA-3a): `session_revocations(id, user_id, scope CHECK IN ('all','family','jti'), jti, family_id, not_before, reason, created_by, created_at, expires_at)` + `session_activity(jti PK, user_id, last_activity, bound_key_jkt, created_at)` — both FORCE RLS with self-read-only policies; worker pool (BYPASSRLS) for reconcile + prune. `conditional_access_policies.session_control JSONB` column. Seeds `feature.cae_runtime` and `feature.token_binding` (both DEFAULT OFF).
- `reducers/admin_reset_password.sql` — `admin_reset_password(p_actor_id,p_target_id,p_domain_scope,p_password_hash,p_must_change)→BIGINT` is the authoritative admin credential-reset transaction. Lock order is V172 authority fence → identity-person fence → target protection/user row → OAuth/session rows. Under that fence it requires one live persisted assignment that owns both `users.password_reset` and current domain/OU/set reach; it never trusts a stale JWT claim or `admin_can_manage`'s zero-assignment compatibility arm. Guest refusal occurs only after reach so out-of-scope account class is hidden. Password mutation and `revoke_user_sessions(...,'all','admin_password_reset',...)` commit together. Worker-owned pinned-search-path `SECURITY DEFINER`; BZ060/BZ061 are no-oracle 404 and in-scope BZ221 is 409.
- `reducers/revoke_user_sessions.sql` — `revoke_user_sessions(p_user_id, p_scope, p_reason, p_created_by, p_jti, p_family_id)→BIGINT` — CA-3a live revocation. Every scope invalidates pending identity-link elevations and writes expiry-bearing enforcement/audit/NOTIFY evidence. `all` owns complete revocation and compacts to one user watermark; `family` revokes matching OAuth anchors and compacts by family; `jti` removes the matching persisted web session and compacts by JTI. All/JTI use the 31-day access-token bound; family retains the later exact OAuth expiry. BZ097 rejects illegal scope or a missing exact targeted identifier.
- `reducers/set_session_control.sql` — `set_session_control(p_policy_id, p_actions, p_session_control, p_actor, p_ip)→VOID` — single validator for canonical/schema-v1 policy actions and `session_control` JSONB; rejects invalid/conflicting verbs, unknown keys, bad enums, `strict_location` non-boolean, and malformed `sign_in_frequency`. As a standalone writer it takes the reachability fence before locking the complete stored tuple, runs the re-entrant `ca_lockout_guard` with proposed actions, then atomically updates both columns, writes audit, and notifies. BZ098 on validation failure; BZ081 on unknown policy; BZ080 on lockout.
- `reducers/policy_session_view.sql` — `policy_session_view(p_policy_id)→JSONB` — single read-model for the admin UI and what-if tool. `action`/`limited_web` use `ca_policy_effective_action`, keeping top-level, canonical nested, schema-v1 nested, and matching-dual projections aligned; session-control fields are unchanged. STABLE; no notify; no state bump.
- `reducers/prune_session_runtime.sql` — `prune_session_runtime()→INT` — daily cron prune: deletes `session_revocations WHERE expires_at < now()` + `session_activity WHERE last_activity < now() - 7 days`. Must run on the `DB_WORKER_DSN` (BYPASSRLS) pool — FORCE RLS blocks non-worker deletes. Wired as the `prune-session-runtime` daily cron (04:15, `internal/cron/tasks.go`).
- `tests/session_revocations_runtime_cae_rls.pg` — pgTAP: V035 schema assertions (tables exist, FORCE RLS on both, scope CHECK, conditional NOT NULL constraints for jti/family scopes, `session_control` column on policies).
- `tests/admin_reset_password.pg` — pgTAP: 9 assertions covering production-role execution, password mutation, complete session/OAuth revocation, all-scope evidence, and current OU denial with zero mutation/revocation side effects.
- `tests/revoke_user_sessions.pg` — pgTAP: 24 assertions covering expiry-bearing payloads, bounded/compacted all enforcement, exact family/JTI effects, sibling survival, complete OAuth/HTTP/WS/elevation cleanup as owner and `setjoin_app`, and BZ097 invalid inputs.
- `tests/set_session_control.pg` — pgTAP: validation gates, canonical/schema-v1/matching-dual projection parity, loaded advisory-before-row lock order, standalone BZ080 rollback, happy-path update/audit, and BZ081 not-found coverage.
- `tests/prune_session_runtime.pg` — pgTAP: 2 assertions (expired row pruned, live row survives).
- **V036 — `ca_limited_web_allowlist`** (CA-3a Task 3 LOCKSTEP). Extends `ca_validate_policy_document` (CREATE OR REPLACE) to accept the `limited_web` action verb in the top-level grants `action` field (browser-only session restriction — restricts to browser, blocks native apps/IMAP/SMTP). LOCKSTEP: `shared/threat/policyschema.go allowedActions` gained the same entry in the same commit.
- **V037 — `session_revocations_insert_policy`** (CA-3a bug-fix; superseded by **V289**). Originally added a permissive `session_revocations_app_insert` (`FOR INSERT WITH CHECK (true)`) policy for `setjoin_app`. **V289** (`V289__wave18e_close_legacy_open_rls_policies.sql`) dropped all 4 legacy open `TO PUBLIC` policies (`session_revocations_admin_read`, `session_revocations_app_insert`, `user_devices_admin_read`, `devices_admin_read`) and replaced them with strict `TO setjoin_app` user-scoped policies (`user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint`); cross-tenant/admin and pre-auth device lookups run via `setjoin_worker` (`BYPASSRLS`).
- **V038 — `offline_policy_perm`** (offline #2a). Registers `mail.offline_policy` in `admin_permissions` (category `Mail`, sensitive, description "Offline-cache governance: policy CRUD and org enable/disable toggle") and appends it to the Super Admin role group. `AllPermissions` count ⇒ 29. Idempotent (`ON CONFLICT DO NOTHING` + array-append guard).
- **V039 — `offline_governance`** (offline #2a). Creates: `offline_policies` (`id BIGSERIAL PK, name TEXT, scope_type CHECK IN ('global','group','user'), scope_id BIGINT, enabled BOOLEAN DEFAULT false, max_offline_days INT, require_approval BOOLEAN DEFAULT true, wipe_on_logout CHECK IN ('always','admin_default','never'), priority INT, created_at, updated_at`; one global disabled seed row so the resolver always finds a fallback; R4 exception — org-level table, handler-RBAC-gated via `mail.offline_policy`). Adds to `user_devices`: `device_id BIGINT FK→devices(id), fingerprint_hash BYTEA, offline_approval CHECK IN ('pending','approved','denied','revoked') DEFAULT 'pending', offline_approval_at, offline_approval_by BIGINT, offline_opt_in BOOLEAN DEFAULT false, offline_window_days INT`; partial UNIQUE INDEX `user_devices_user_fp_uniq ON (user_id, fingerprint_hash) WHERE fingerprint_hash IS NOT NULL`. Also adds RLS (ENABLE+FORCE) on `user_devices` (self-read/write via `user_id = current_user_id GUC`; admin via worker/BYPASSRLS pool) — the first RLS touch on this table.
- **V040 — `devices_rls`** (offline #2a R4 backstop). Adds ENABLE+FORCE RLS on `public.devices` (missed by V033). Adds `devices_self` policy (FOR ALL, USING + WITH CHECK `user_id = current_user_id GUC`). Its original `devices_admin_read` SELECT policy (`USING (true)`) was dropped in **V289**; cross-tenant admin/pre-auth reads run via `setjoin_worker` (`BYPASSRLS`).
- **V041 — `wipe_ack`** (offline #2b). Adds `user_devices.wipe_acked_at TIMESTAMPTZ` (NULL = wipe not yet confirmed by the client). Set by `offline_device_wipe_ack()` (BZ101) when the native client posts its wipe-ack. Pure audit column — the durable offline-deny is `offline_approval='revoked'` (V039). Idempotent (`ADD COLUMN IF NOT EXISTS`).
- **V042 — `changes_journal`** (offline #3 Part B). Creates `public.jmap_changes_journal(mailbox_id BIGINT NOT NULL, state_seq BIGINT NOT NULL, message_id BIGINT NOT NULL, op TEXT NOT NULL CHECK (op IN ('created','updated','destroyed','resync')), created_at TIMESTAMPTZ DEFAULT now())`, PK `(mailbox_id, state_seq, message_id)`. Enables and FORCE's RLS with `jmap_changes_journal_tenant_isolation` policy (USING: `mailbox_id = current_setting('app.current_mailbox_id', true)::bigint`). Creates `(mailbox_id, created_at)` and `(mailbox_id, state_seq)` indexes. Idempotent (`IF NOT EXISTS` / named constraint guards). Loads `append_change.sql`, `prune_changes_journal.sql`, and the revised `notify_state_change.sql` seam for the existing-DB path. (Note: `mailboxes.journal_sentinel_count` / `journal_precise_count` hit-rate counter columns were planned but NOT implemented in V042 or `append_email_change` — deferred observability follow-up; see TODOS.md.)
- **V043 — `ca_3b_tou_mtls_risk`** (CA-3b; structural only — behaviour gated default-OFF behind `feature.conditional_access` + `feature.user_risk`). Creates `terms_of_use` (admin-authored org-wide ToU docs: `name/version/body_md/lang/require_scroll/enabled`, UNIQUE(name,version,lang); **no per-user RLS** — admin-table pattern like `conditional_access_policies`, gated at the app layer on `access.policy_*`) and `terms_of_use_acceptance` (per-user `user_id/tou_id/version/accepted_at/source_ip`, PK(user_id,tou_id); RLS ENABLE+FORCE, `toua_self` self-scope on the `app.current_user_id` GUC). Creates `user_risk` (`user_id PK / score smallint 0-100 / level none|low|medium|high / signals jsonb`; RLS ENABLE+FORCE `user_risk_self` self-read — the worker writes via BYPASSRLS). Seeds the `feature.user_risk` toggle row (DEFAULT FALSE). Reducers operating on these tables ship via the reducers glob (not this migration): `record_tou_acceptance(p_user_id, p_tou_id, p_version, p_source_ip)` — self-scoped acceptance upsert (R2/R3), BZ102 on missing/disabled doc or stale version; `compute_user_risk(p_user_id)` — deterministic local scorer over a 24h `auth_attempts` window (failed-auth velocity ≥6 + country-pair impossible-travel under a 120-min floor), revokes the user's live sessions on a transition INTO `level='high'` (`app_notify('session_revoke', …)`), BZ103.
- **V044 `auth_attempts_rls`** (CA-3b R4 backstop). `compute_user_risk` is the first cross-user reader of `auth_attempts`, which had no RLS fence at all. ENABLE+FORCE RLS + `auth_attempts_self` (SELECT where `target_username` = the GUC user's email) + `auth_attempts_admin_read` (`SELECT USING true`). ENABLE and FORCE propagate to all partitions. [V036](#rust-conditional-access-transactions-313) drops the separate V027 `ca_signin_log` policies.
- **V045 — `ca_3b_remediation_allowlist`** (CA-3b Task 4 LOCKSTEP). Adds `require_terms` + `require_risk_remediation` to the `ca_validate_policy_document` SQL action allow-list — the mandatory SQL mirror of the Go `shared/threat/policyschema.go` `allowedActions` addition (CA-F rule: action-verb additions ship in BOTH simultaneously).
- **V046 — `sessions_auth_method_certificate`** (CA-3b Task 7 LOCKSTEP). Extends the `sessions.auth_method` CHECK to accept `'certificate'` (DROP + re-ADD) so the priority-5 `certAuthMethod` mTLS path can write session/login rows. UNLOGGED table — the ALTER generates no WAL.
- **V112 — `task_lists`** (shared/team task lists, Phase 1; plan `retired-docs:superpowers/plans/archive/2026-07-08-shared-team-task-lists.md`). Creates `task_lists` (USER-keyed `owner_user_id`, `name`, `color`, `state_seq` — the per-list sync token bumped in-txn by `notify_task_list_state`) + `task_list_members` (`list_id`, `user_id`, `role` `owner`|`member`, `added_by_user_id`). Adds `tasks.list_id BIGINT REFERENCES task_lists(id) ON DELETE SET NULL` — a shared task stays a `tasks` row (recurrence/checklist/activity/reminders/sort_order all work for free), re-personalizing into its creator's own list on list delete. Both new tables get a **latent** ENABLE+FORCE RLS backstop (V090 shape, `app.current_user_id` GUC only — inert until the `setjoin_app` DSN flip): deliberately NARROWER than the app layer — `task_lists`' policy is a pure `owner_user_id` column check (no reference to `task_list_members` at all) and `task_list_members`' policy is "own row, or the owner sees every row (checked against `task_lists`)" — a genuine bidirectional member↔owner cross-table (or same-table self-join) policy recurses infinitely in Postgres ("infinite recursion detected in policy for relation"), tried and reverted; see the migration's own header comment. `tasks` itself stays RLS-less (its recorded V102/ARCH-006 posture) — shared-task isolation is the in-reducer `task_list_role` membership predicate on `workerPool`, never a `tasks` RLS policy. Seeds `feature.shared_task_lists` toggle (DEFAULT OFF). New reducer families: `notify_task_list_state.sql` (the shared-list seam — OWNS the `state_seq` bump, unlike the task secondary seam, fans a `tasklist_changed` push out on every member's EXISTING `task:{mailbox_id}` channel, zero new subscription plumbing), `task_lists.sql` (role probe + create/update/delete + add/remove member + get-with-roster; BZ130 not-owner/not-member no-oracle 404, BZ131 invalid arguments), `task_list_tasks.sql` (member-scoped list task read + the member-scoped `task_list_task_set` create/update/destroy, one call doing its own per-key JSONB loop like `jmap_task_set_*`; BZ132/BZ133 mirror BZ130/BZ131 for this file + `tasks_assigned.sql`), `tasks_assigned.sql` (`tasks_assigned_to_me` — the cross-mailbox "assigned to me" read; `task_assignee_set_status` — the assignee's one legal status-only mutation). `jmap_task.sql`'s `jmap_task_get`/`jmap_task_query` gain the personal/shared split (`AND list_id IS NULL` on the unfiltered path; an explicit-id `Task/get` still resolves a list task on the caller's own mailbox — deep links keep working). `jmap_task_comment.sql`'s `task_comment_create`/`task_activity_list` gain a membership OR-arm (`task_list_role` translates mailbox→user once) so a shared task's activity feed opens for every list member; `task_activity_list`'s read is scoped by `task_id` alone now (not also `mailbox_id`) — a shared task's feed rows carry whichever member authored each one. Tests: `tests/task_lists.pg` (33), `tests/task_list_tasks.pg` (24), `tests/tasks_assigned.pg` (14), `tests/rls_task_lists.pg` (19, the latent-RLS proof, `rls_mailbox_delegates.pg` shape). Next free migration: **V113**.

---

## Work Guidance

- Follow all root AGENTS.md conventions: `p_`/`v_` prefixes, `BZ0xx` error codes, state bumps in same transaction, no `NOT NULL` on params.
- Keep reducer files short and single-purpose. If a file grows beyond 300–400 lines, extract helper functions.
- When adding a new feature toggle, add it to the feature table above and seed it with `ON CONFLICT DO NOTHING` in the relevant migration.
- Mutations to `message_tags` must rely on the BEFORE INSERT exclusive-group trigger — do not manually delete competing tags except inside `set_message_location()`.
- When writing new schema: check whether a monthly-partitioned table is appropriate (anything receiving per-message rows). Partitioned tables need a `_default` catch-all partition.
- `app.skip_rules`, `app.skip_dlp`, `app.skip_retention`, `app.skip_journaling` session vars are recognized by `send()` / `deliver()` to make reducers testable without side effects. Use `SET LOCAL app.skip_rules = 'true'` in pgTAP tests that don't want rule side-effects.
- The `message_recalls` table (V074) uses `message_id TEXT` (RFC 5322 Message-ID), not a numeric FK — do not confuse with `messages.id BIGINT`.

---

## Verification

```bash
# Rebuild test schema from scratch, then run the full pgTAP suite:
bash scripts/load-test-schema.sh
bash scripts/ci/run-pgtap-lane.sh scripts/pgtap-known-red.txt -d mailserver_test

# Check domain syntax and multilingual search, including the partitioned GIN indexes.
pg_prove -d mailserver_test sql/tests/054_check_constraints.pg sql/tests/fulltext_search.pg

# Verify SQL contracts and all table scopes with the disposable test DSNs.
bash scripts/guards/check-rust-sql-contracts.sh
(cd server && REQUIRE_DB=1 cargo test --locked -p setjoin-pg --test suite_misc rls_full_matrix)

# Count reducer functions:
grep -rn 'CREATE OR REPLACE FUNCTION' sql/reducers/ --include='*.sql' | wc -l
```

---

## Child DOX Index

- [V036 reducers](reducers/README.md#mail-integrity-v036) cover direct batch staging,
  mailbox query states and the primary IMAP folder after Archive and Undo.
- [Backup recovery](reducers/README.md#backup-recovery) covers installation identity and operator evidence.
- [Approval governance](reducers/README.md#approval-governance) covers policy contracts, permissions and consumer-specific execution.
- [Drive version checkouts](#drive-version-checkouts) cover per-ref saves, hard-lock rejection and soft-lock branching.
- [JMAP Contacts](reducers/README.md#jmap-contacts) covers contact edits and photo ownership.
- [JMAP Tasks](reducers/README.md#jmap-tasks) covers personal task reads, directory labels and task state.

- [Reducer contracts](reducers/README.md#rule-engine) include action outcomes, sweep attribution, Quick Steps, reply resolution, rescue and expiry.
- [Authentication and threat reducers](reducers/README.md#authentication-and-threat-reducers) cover account protection and sign-in processing.

## Rust operation receipts (V276)

[V276__rust_operation_receipts.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V276__rust_operation_receipts.sql) adds Rust-owned opaque operation
commit metadata for the shared `setjoin-pg` authority helper. The UUID primary
key, static family/command names and timestamp contain no user data, so the table
is RLS-exempt (written table comment). `setjoin_owner` owns it; `setjoin_app`
receives only SELECT/INSERT while `setjoin_worker` receives SELECT/INSERT/DELETE.
[V284__rust_operation_receipts_retention.sql](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V284__rust_operation_receipts_retention.sql) (#473) indexes
`committed_at`, revokes PUBLIC and tightens the table grants (restated in
`scripts/provision-roles.sql` after its blanket table GRANT), and installs the
worker-only `SECURITY INVOKER` reducer `prune_rust_operation_receipts(integer
DEFAULT 5000)` (`reducers/prune_rust_operation_receipts.sql`) using
`cron_retention_days('rust_operation_receipts_retain_days', 30)` and
`ORDER BY committed_at, operation_id LIMIT p_batch_size` over PK `operation_id`.
Receipt insertion commits with the command; Rust-only receipt rows are excluded
from golden business-effect comparisons. See the [executor contract](../server/crates/pg/DOX.md#mail-effect-receipts-257265779).

V335 pins the selected federation frame UUID in `federation_outbox.sent_operation`.
A late first ACK must still match the current row before settlement. Webhook
delivery stores the normalized envelope digest in the nullable UUID column
`payload_digest` on the dispatch receipt. Pruning a delivery log preserves replay
checks. V284 retention removes the dispatch key and digest in one row.

## Approval governance

For pre-cut investigations, use the [original V334 retention procedure](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/docs/guides/UPGRADE_RECOVERY.md#before-crossing-v334).
Only a dedicated migration transaction can move V110 rows. It checks FORCE
RLS visibility as the worker, takes a locked inventory, validates workflow
dependencies and checks the copy before removing the exact originals.
`retired_approval_records` retains the original kind, key, JSON image and
SHA-256 digest. Receipt references remain indexed GC roots. The application
cannot read the archive or use it for downloads. Reprovisioning must preserve
worker read-only access and the generation column grant. Check both with
[retention tests](tests/retired_approval_records.pg).

V334 limits global policy management to `mail.external_send`, `mail.group_moderation`,
`rbac.jit_activation`, `guest.invite`, `drive.export` and `drive.share`.
Use the [typed policy commands](reducers/README.md#approval-governance) with the
verified actor, user transaction and connection-derived IP. The app can read
policies subject to V073 RLS. It has no direct policy writes or generation access.
The worker-owned command locks the authority fence and the consumer generation
even for an empty collection. Each committed command advances that generation
once, records a core audit and queues one `approval_policy_changed` intent.
An error in any of those steps rolls back the command.

Personal decisions also support `drive.access`, which has a separate policy
administrator. Identity transitions and mailbox purges use
their own commands and authority. Personal submission binds the requester
and domain to the caller. External group moderation stores a null requester
and has no personal withdrawal. Assignment snapshots one active delegate at
creation. Setting or clearing delegation locks the user, increments
`users.approval_delegation_revision`, audits and queues
`approval_delegation_changed` without rewriting pending assignments.

The request starts at revision 1. The revision trigger counts a transition
from pending once, including approval and immediate application. Decisions
recheck the expiry time and authority after locking the pending request.
Requester cancellation and the worker expiry sweep use the same lifecycle
events as decisions. Expiry handles at most 100 due personal requests per
call and skips locked rows. The consumer's apply or cleanup, request status,
audit and notification commit together. Moderation binds the held group to
the resolved mailbox and requires a surviving member copy, including nested
expansion. An empty or entirely failed fan-out rolls back the decision and
restores the hold with retryable `BZ333`. External send release runs the
original submission through `send`, including current DLP enforcement.
A block at submission creates no approval request. A block during replay
rolls back the decision and leaves the original request pending.
[ARCH-042](../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)
excludes overrides from First Core GA. [#852](https://github.com/setjoin/setjoin/issues/852)
tracks evaluation after release.

Run the policy, lifecycle, expiry, delegation, capability and retained consumer
pgTAP suites. The nextest `suite_admin` [approval races](../server/bins/setjoind/tests/approvals/races.rs)
check seven blocked writers via `pg_stat_activity`, nonblocking expiry with
`SKIP LOCKED`, and the committed revisions, generations, audits and intents.

### Rust Drive core transaction wrappers (#274)

`drive_rust_list_spaces` provisions and lists spaces in one transaction.
It binds `p_user_id`, filters through Drive access helpers, and retains the
existing personal-space reducer's audit, state and notifications.
`tests/drive_rust_list_spaces.pg` checks results, repeats and constrained-app
isolation. The [Drive suite](../server/crates/domains/drive/DOX.md#verification)
checks HTTP and committed rows.
`drive_rust_node_patch` composes rename then move without splitting their
transaction. `tests/drive_rust_node_patch.pg` checks combined success,
move-failure rollback and foreign denial under the constrained app role.
`drive_rust_preview_audit` retains the fifteen-minute actor/version audit
window and calls the canonical audit writer. Direct calls default to a current version/space capability fence. The adapter
sets its internal admission flag only after verified metadata admission, preserving
the audit of an already admitted open after concurrent revocation. Constrained-app
pgTAP retains foreign no-effects without admission and checks this admitted-read
case as well as sequential deduplication. This composes existing authority, without bypass.

### Rust Drive content-view audit transaction (#275)

`drive_access_audit_view` in `sql/reducers/drive_access_audit.sql` looks up views
by actor, space and version in the preceding 15 minutes. It appends via
`drive_access_audit` only when absent. The gateway supplies an authenticated
actor and admitted metadata. The reducer also checks the current-user GUC.
There is no new uniqueness lock, state bump or notification. The public
pgTAP contract is `tests/rust_drive_audit_view.pg`. Repeated HTTP reads
verify the full audit chain and absence of unrelated writes.

### Rust Drive statement snapshots (#275)

`rust_drive_content_meta` preserves metadata admission and subsequent
manifest SELECT as separate statements in one user-scoped transaction.
The function is volatile so a membership revocation committed between them
changes manifest RLS visibility. The admitted metadata still drives the later view
audit. The `content_revoked` test checks the empty, truncated stream,
retained audit and absence of storage I/O.
`drive_file_restore_version_with_manifest` (in `sql/reducers/drive_file_restore_version.sql`,
consolidated from retired `rust_drive_restore_version` in #144 / V305) wraps the
canonical restore and fresh source-manifest read; any read failure rolls the whole
save back. The public app-role contracts are `tests/rust_drive_transfer_snapshots.pg`.

### Rust admin role transactions (#278)

`rust_admin_role_create|update|delete|assign|remove` mirror frozen Go's F01 role
transactions (`admin_roles.go`) in Go's check order and return `{status,detail,id}`;
the Rust adapter rolls back every non-success status, so problems leave no rows or
receipt. Data and audit commit together (Go audits separately, best effort). SoD mode
reads `feature_toggles`, the permission-class map is a caller parameter, and
`admin_protection_check` errors propagate so the adapter can audit the denial after the
rollback. No table, grant or seed changes; Go keeps its original calls (follow-up: retire
them). Server contract: [Admin identity DOX](../server/crates/domains/admin-identity/DOX.md#roles-and-access-governance-278281).
`tests/rust_admin_role.pg` covers authority fence order, scope confinement and rollback.

### Rust admin scope-set transactions (#279)

`rust_admin_scope_set_create|update|delete|member_add|member_remove` mirror frozen Go's
F01 scope-set handlers (`admin_scope_sets.go`) in Go's check order. Create returns the id
and update a found flag; delete and the member reducers return `{status,detail}` and the
Rust adapter rolls back every non-success status, so refusals leave no rows or receipt.
Duplicate names raise 23505 (adapter answers 409); the in-use RESTRICT trigger's P0001
is caught inside delete for Go's grant-count message. Data and audit commit together (Go
audits in a second autocommit). Edge validation (JSON, required fields) stays in Rust, as
in Go. No table, grant or seed changes; Go keeps its calls (follow-up: retire them).
Server contract: [Admin identity DOX](../server/crates/domains/admin-identity/DOX.md#roles-and-access-governance-278281).
`tests/rust_admin_scope_set.pg` covers audit atomicity, reach refusals and idempotence.

Owner-approved security fix 2026-11-05 (#384, #510): each scope-set reducer derives the
caller's restriction itself from `admin_domain_restriction(actor, '{scope_sets.manage}')` (0 =
live organization-wide grant, a domain id, or -1 = no usable grant, e.g. an OU/set-confined
holder of a domain-less role group); the set's domain comes from its row, the predicate sits in
the statement's own WHERE (R3), a foreign or domain-less set answers as if missing and create
refuses another domain's id. The signatures are the original ones (later arities are dropped).

### Domain-scoped admin boundaries (#510)

`admin_org_wide_grant(actor, perms[])` is the org-wide gate for objects that belong to the
whole organization; `admin_domain_restriction` derives the 0/domain/-1 restriction and
`admin_can_reach_perm` / `admin_perm_unconfined` are the permission-aware twins of
`admin_can_reach` and `is_unconfined` (only grants carrying the route's permission count).
`rust_admin_department_create|update|delete` refuse (403, Go's text) an actor whose
`users.create` grants are not OU-confined unless one is org-wide (#402); departments carry
no domain; `assign_user` reaches the user through a `users.create` grant. `rust_ca_policy_scope_reach`,
`rust_ca_policy_row_reach` and `rust_ca_policy_audit_reach` (#467) decide whether a
conditional-access policy is in a domain-scoped admin's reach (org-wide grant, or a
`user`-scoped policy of a reachable user); the Rust statements repeat them in-statement.

### Rust admin organization-policy transactions (#372)

`rust_admin_department_create|update|delete|assign_user` and `rust_admin_eap_reorder` own
department and email-address-policy mutations in one transaction each. Department reducers
return `{status,detail[,id]}` and every non-success status rolls back cleanly: `create` and
`update` validate `parentId <= 0` up front (400), and `update` also validates empty field sets,
self/descendant parent moves, and int4 `sortOrder` bounds before any subtree path rewrite so a
refusal or SQL error never leaves rewritten paths behind (#184). `rust_admin_eap_reorder` uses a
two-phase priority update inside one transaction so swapping two enabled policies succeeds without
colliding on `eap_priority_unique_idx` (#184). No table, grant or seed changes. Server contract:
[Admin identity DOX](../server/crates/domains/admin-identity/DOX.md#departments-and-email-address-policy-372).
`tests/rust_admin_org_policies.pg` covers paths, refusals, atomic rollback and enabled-policy swaps.

### Rust MDM policy transactions (#310)

`rust_mdm_policy_delete` and `rust_mdm_policy_reorder` own MDM policy delete (advisory-locked enabled-global count,
refuses deleting the last enabled global policy with 409 while permitting disabled global deletes, DELETE, #217) and
reorder (per-id UPDATE loop). Both are invoker-rights with the caller's actor GUC. The wipe arm reuses
`mdm_device_wipe_arm`; `rust_device_enroll_transition` preserves the caller's `app.current_user_id` GUC under FORCE RLS
so own-device transitions succeed under `setjoin_app`, while `rust_device_enroll_transition_admin` computes
`admin_can_reach_perm(..., ARRAY['mam.write'])` inside the reducer for `AdminWriteTx` admin transitions (#217/#435).
`tests/rust_device_enroll_transition.pg` and `tests/rust_mdm_policy.pg` cover both wrappers, refusals, delete, and
reorder. Server contract: [Devices DOX](../server/crates/domains/devices/DOX.md).

### Rust admin group-mapping update (#369)

`rust_admin_group_mappings_put` runs `UpdateGroupMappings` in one transaction: sorted `admin_role`
label validation, `roles.manage`, `admin_authority_fence()`, per-label Rule A and scope checks,
SAML update (404 when unknown idp; #180) or OIDC `jsonb ||` merge (preserving >2^53 integers without
float64 loss; #180), and `sso_admin_role_grant_authority` refresh (replacing legacy V244
`authorized_by: null` entries with `p_actor` on save). Returns `{status,detail}` (204 on success)
and writes nothing on any other status. Covered by `tests/rust_admin_group_mappings_put.pg`.
Server contract: [Admin identity DOX](../server/crates/domains/admin-identity/DOX.md#identity-sources-and-jobs-369).
### Rust admin user-lifecycle transactions (#282)

`rust_admin_user_create|update|delete` own worker-pool user lifecycle transactions
and run on the worker credential: the webhook publication reducers are worker-only and the delete
cascade is cross-tenant. Create resolves the local domain from the canonicalized address (`p_email`,
#177), applies the domain-scope gate, calls `provision_account` create-only and then
`webhook_user_changed_publish`; update names only the supplied columns (an `UPDATE OF` trigger fires
on SET membership) with the domain scope in the same WHERE; delete checks existence for both
global and domain-scoped admins (404 on missing user id; #177), then reach, protection check,
publication and cascade. Each answers `{status,...}` and the Rust adapter rolls back every
non-success status. `admin_protection_check` errors propagate for the adapter's autonomous denial
audit. `rust_admin_user_secure` revokes OAuth families and sessions then calls `secure_account`;
`rust_admin_app_password_revoke` adds `app_password_revoke` audit to the revoking UPDATE (one
transaction); `rust_admin_user_sign_ins` sets `app.current_user_id` to the target for the forced-RLS
`login_events` read; both repeat the domain gate inside the statement (R1/R3). Password reset and
CSV rows call the existing `admin_reset_password` and `provision_account`. Server contract:
[Admin identity DOX](../server/crates/domains/admin-identity/DOX.md#user-administration-277-282).
`tests/rust_admin_user_lifecycle.pg` covers statuses, rollback and the RLS read.

### Rust Guests transaction wrappers (#272)

`rust_guest_profile_save` writes the profile and reads its representation
in one transaction. Both calls use the authenticated actor. Canonical
reducers check live permission and domain reach. No state or publish
effect is added. See [Guests](../server/crates/domains/guests/DOX.md),
`tests/rust_guest_profile_save.pg` and the `setjoind` target `suite_admin`
group `guests` for response, row and audit checks.

`rust_guest_status` preserves Go's authority fence and permission-bearing target
prelock before `guest_set_status`. The false result is Go's plain target 404 and
must roll back without a receipt. Lifecycle data, revocations, audit and publish
remain the canonical reducer's one transaction. No pooled role switch is used.

`rust_guest_invite.sql` preserves the direct, reinvite and approved guest mint
transaction boundaries. Raw credentials never enter SQL. Rust validates the
returned sender and public URL before committing; delivery follows commit and
cannot roll back a pending invitation. Canonical reducers retain scope checks.

`rust_guest_invite_disclosure` and `rust_guest_invite_accept_{read,finish}` (#342)
mirror frozen Go's pre-auth acceptance on the worker credential (FORCE-RLS
deny-all table). Token possession is the authority: every predicate binds the
SHA-256 hash and its pinned guest. Terminal verdicts roll back before the caller's
delay; an elapsed link commits only its `expired` settlement. Passwords over 72
bytes or containing NUL are never bound (flags). Rust hashes under the read reducer's locks; finish
consumes, activates and audits in one commit, no notify. Tests:
`tests/rust_guest_invite_accept.pg`.

### Rust mail security transactions (#320)

`rust_mailsec_quarantine_release|reject` mirror frozen Go's user and admin quarantine
handlers: the ownership-gated `UPDATE quarantined_messages` (owner predicate in the same
WHERE; `p_admin` lifts it for the org-wide console gate), then `release_quarantine_tags`
(release) or the user soft-delete / admin hard delete with swallowed error (reject), in one
transaction. Go commits the UPDATE before the follow-up; the reducer rolls both back
(reviewed divergence, fault-only). Worker credential. No table, grant or seed changes; Go
keeps its inline SQL (follow-up: retire it). Server contract:
`server/crates/domains/mail-security/DOX.md`.

`rust_mailsec_queue_retry|bounce` (#321) are frozen Go's admin outbound-queue UPDATEs verbatim
(retry: deferred/pending only; bounce: any row, the DSN trigger and BZ012 status guard run in
the statement); false when no row matched. Worker credential; the queue is global, so authority
is the gateway's `queue.write` check. No table, grant or seed changes.

`rust_mailsec_sender_list_replace`, `rust_mailsec_sender_never_block` and `rust_mailsec_report`
(#322, `rust_mailsec_spam.sql`) are frozen Go's multi-statement spam-slice writes for the
sender-control center OFF path, one transaction each, user from the verified token. The
single-statement writes of the slice (trusted senders, external-sender toggle, admin model
switches with `admin_can_reach` folded in) are direct receipted statements, and the center-ON
paths call the existing `sender_list_*` / `sender_control_*` reducers unchanged. A spam report
emits `pg_notify('spam_train', {user_id, message_id, is_spam})` where Go enqueues in-process.
No table, grant or seed changes. Server contract:
`server/crates/domains/mail-security/DOX.md`.

`rust_mailsec_tls_policy_set` and `rust_mailsec_tls_config_set` (#323, `rust_mailsec_tls.sql`) are
frozen Go's admin TLS writes: the outbound policy's upserts (including optional
`outbound_tls_pqc_enabled` boolean via 4th parameter `p_pqc_enabled DEFAULT NULL`, #752) plus the `config_changed`
notification, and `ConfigStore.BatchSet` for `tls_*` keys plus the `tls_config_set` audit row,
one transaction each (Go commits them separately; reviewed divergence, fault-only). Secret
(`_enc`) values are sealed in Rust before the call. Worker credential; `system_config` is global.
No table, grant or seed changes.

`rust_mailsec_smime_anchor_import` and `rust_mailsec_smime_anchor_delete` (#328,
`rust_mailsec_smime.sql`) are frozen Go's admin S/MIME trust-anchor writes: one
`smime_trust_anchors` row per certificate of the bundle, and the domain-scoped DELETE, each with
the `smime_trust_changed` notification in the same transaction (Go inserts row by row and
notifies best effort; reviewed divergence, fault-only). The table is global (no RLS); the
caller's domain scope is a parameter resolved from the verified token. No table, grant or seed
changes.
`rust_mailsec_dlp_patterns_replace` (#325, `rust_mailsec_dlp.sql`) is frozen Go's `PUT /admin/dlp/patterns`:
delete every `is_pattern` row, insert the submitted rows (priority = position), one transaction; each failure is
re-raised (`dlp_clear_failed`, `dlp_save_failed`) because Go's two 500 details differ. The click reducer
`link_protect_check_and_audit` is reused unchanged. Worker credential; no table, grant or seed changes.
`rust_mailsec_ip_rule_create` and `rust_mailsec_ip_rule_delete` (#326, `rust_mailsec_threat.sql`) are
frozen Go's admin IP-rule writes: the `ip_rules` change plus Go's best-effort `ip_rule_*` core audit
row in one transaction (Go commits them separately; reviewed divergence, fault-only). The actor is
the verified token's user; `ip_rules` is global. Worker credential. No table, grant or seed changes.

### Rust user settings transactions (#306)

`rust_settings_signature_put` implements PUT /settings/signatures (locks the user row `FOR UPDATE`,
100-row admission, `is_default` clear, upsert, `set_signature_default` role flip, #232) as one
transaction keyed by the verified actor; `rust_settings_undo_delay_put` mirrors PUT /settings/undo-send's read-merge-write
of `users.view_prefs`. Caller-owned validation stays in Rust as in Go. No table, grant or seed
changes. Server contract: `server/crates/domains/user-settings/DOX.md`.

### Rust platform system transactions (#443)

`rust_platform_sod_mode_set` mirrors frozen Go's PUT /admin/dengbao/sod-mode: turning ON runs
`admin_sod_precheck()` (deterministically ordered, #236) and the `dengbao.sod_mode` flip in one transaction (any violation
returns `{"violations":[..]}` and writes nothing), turning OFF is unconditional, and both write
the core audit row. `rust_platform_welcome_test_send` implements the welcome-email test send:
primary mailbox, personalization, `{{Placeholder}}` substitution and `deliver()` into the
caller's own inbox (#236; worker credential). Server contract:
`server/crates/domains/platform/DOX.md`.

The user-settings domain calls `vip_sender_set`, `vip_senders_list` and `offline_device_set_preferences`
under the verified request scope. V315 retires the former Rust compatibility wrappers.

`rust_session_revoke_one`, `rust_sessions_revoke_all` and `rust_secure_account_self` (#308) mirror frozen Go's
self-service session revocation and "this wasn't me" securing as one transaction keyed by the verified
user, composing `revoke_user_sessions` / `secure_account` unchanged; `tests/rust_settings_sessions.pg`.

### Rust mailbox admin transactions (#292)

`rust_admin_mailbox_delete` and `rust_admin_folder_create|update|delete` mirror frozen Go's
`MailboxesHandler` (`admin_mailboxes.go`) for the F05 mailboxes slice. Delete runs on the
worker credential (cross-tenant fan-out) in Go's statement order; the folder reducers run
Go's tag/folder statement pairs in one transaction, swallowing the paired tag statement's
errors exactly as Go only logs them. Each takes the admin's domain scope and repeats it in the
write (R3); the adapter still answers Go's 403/404 from its own pre-read. Mailbox create and
update stay single receipted statements in Rust. No table, grant or seed changes; Go keeps its
inline SQL (follow-up: retire it). Server contract:
[Mailboxes DOX](../server/crates/domains/mailboxes/DOX.md).
`tests/rust_admin_mailbox.pg` covers scope fences, the swallowed tag failure and cascade order.

`calendar_subscription_create` / `calendar_subscription_delete` (`reducers/calendar_subscriptions.sql`, folded from `rust_calendar_subscribe`/`rust_calendar_unsubscribe` in #205) own the webcal subscribe transaction (mirrored calendar, then its `calendar_subscriptions` row) and canonical-lock-order unsubscribe delete; pgTAP: `tests/rust_calendar_subscribe.pg`, `tests/mailbox_delete_journal_lock_order.pg`.

`rust_contacts_import_write`/`_remove` (#297, #864) provide per-row contacts import statements (owner-mailbox book check in the same WHERE; CSV upsert regenerates the etag). The 18-arg `rust_contacts_import_write(..., p_upsert, p_replace)` overload executes vCard overwrite atomically (`rust_contacts_import_remove` + 17-arg insert in one transaction; `NULL`/`true,true` rejected with `BZ040`; deleted-without-insert rolls back with `BZ010`) while preserving the 17-arg write and 3-arg remove signatures for additive upgrade compatibility; `calendar_import_ics` (`#864`, `V002`) snapshots each overwritten UID group (master + overrides) and passes it to `jmap_calendar_event_set_create_with_replace` so failed items roll back inside their savepoint without deleting originals, and all-failed overwrites emit no `CalendarEvent` resync sentinel. pgTAP: `tests/rust_contacts_import.pg`, `tests/rust_contacts_import_atomic_overwrite.pg`, `tests/calendar_import_ics_atomic_overwrite.pg`.

## Rust MAM data transactions (#311)

V335 installs the [MAM reducers](reducers/README.md#rust-mam-data-transactions-311)
as `setjoin_owner`-owned invokers with fixed search paths. The app supplies
the verified actor GUC and live domain restriction. FORCE RLS remains active.
Global and group policy writes accept `mam.write` including domain grants.
`rust_mam_global_policy_set` serializes per key in `ORDER BY hashtext(key), key`
order with `pg_advisory_xact_lock` and UPDATE-then-INSERT so NULL-device
keys update in place without duplicating rows (#217).

`rust_mam_device_reachable` checks global authority for zero scope and
otherwise checks the stored owner and domain under the actor's grant.
Device set checks every UPSERT and repeats the check on the `device_events`
insert, even for an empty map. Missing evidence raises BZ081 and rolls
back the map. Lock/unlock derive severity and details in SQL. A missing
delete or unreachable event returns false without notifying. Successful
writes call `rust_mam_notify` in the same transaction. It preserves the
compact `device_policy` payload and tags notification errors for the
[HTTP adapter](../server/crates/admin-adapters/DOX.md#mam-routes).
No MAM command records an operation receipt.

Run [policy tests](tests/rust_mam_policy.pg), [registry projection](tests/mam_device_projection.pg)
and the [HTTP fault tests](../server/bins/setjoind/tests/mam_oracle/mod.rs)
for rollback, both COMMIT cuts, audit, evidence and listener checks.

### Rust Compliance eDiscovery (#289)

`rust_compliance_case_close` combines active-case close and mandatory audit in
one transaction: audit failures roll back the close and return 500 (#218).
Organization-wide permission admission happens at the gateway; the actor comes
only from verified auth. Check `suite_chat` group `compliance_routes`
and `tests/rust_compliance.pg`.

`rust_compliance_message_hold` combines the held-flag UPDATE and mandatory
hold/release audit on the explicit worker credential; UPDATE or audit failures
roll back the transaction and return 500 (#218). S3 Object Lock legal-hold
writes execute natively in the gateway via `S3Store::legal_hold_with_retries`
when `WORM_MODE` and `WORM_LEGAL_HOLD_ENABLED` are enabled.

[V004](dbschema/V004__retire_legacy_compliance_hold.sql) retires the old
four-argument function. The [worker call](../server/crates/domains/compliance/src/sql.rs)
uses five arguments and returns each changed message ID with its receipt time.
On a fresh bootstrap both signatures are absent until reducer replay installs
the five-argument function. An installed V003 must have the expected current
function. The retired one can be present or already absent. A different body,
authority, signature, stored reference or tracked dependency stops the upgrade.
The stored reference check is conservative and can reject a comment. Check
external or dynamically constructed calls separately. The [CLI checks](../server/bins/mailctl/DOX.md#direct-database-commands-354)
cover rollback and retry. [pgTAP](tests/rust_compliance.pg) verifies exact
references and unchanged audit requirements.

`rust_compliance_search_complete` owns count + result rebind (joining `mailboxes mb`
for KQL `mailbox:` predicates, #218) + completion in one transaction. Predicates
use fixed templates/allowlisted operators and columns only; user terms are bound
in `p_values`, never concatenated into SQL. Invoker privileges remain the explicit
worker credential, and search metadata writes repeat the verified creator predicate.

`rust_compliance_export_authorize` rejects empty ID sets (#218), checks active
case/completed persisted bindings, and commits mandatory export audit before
streaming. It uses the verified actor and explicit worker credential; a refusal
never streams bytes. Blob read errors fail with 500 before headers flush (or
abort streaming after flush), while PST remains an audited 501.

## Rust offline governance (#312)

`rust_offline_command` calls the existing offline policy and device reducers as
invoker while preserving the caller's `app.current_user_id` GUC under FORCE RLS
(so `/api/offline/wipe-ack` and own-device commands succeed under `setjoin_app`,
#222). `rust_offline_command_admin` restricts actions to `approve/deny/revoke/wipe`
and computes `admin_can_reach_perm(..., ARRAY['mam.write'])` inside the reducer
for `AdminWriteTx` admin transitions (#222/#440). Actor/mailbox come from sealed
auth. Use `tests/rust_offline_command.pg` and gateway `suite_calendar_mail`
group `offline`. The retired admin enable endpoint returns 410 on writes.
See the [offline contract](../server/crates/domains/devices/DOX.md#slice-offline-312).

### Rust Chat compliance (#291)

`rust_compliance_chat_policy` reproduces policy data plus best-effort global audit.
Its SECURITY DEFINER worker ownership serves the explicit organization-wide exposure
plane without changing pool roles. Each write fences the verified actor's live
manage grant (or the authenticated non-admin signed grant Go trusts). Test seam:
`tests/rust_compliance_chat.pg`; HTTP/effect corpus: the Rust Compliance crate DOX.
`rust_compliance_chat_command` calls canonical case-hold reducers, retaining their
mandatory channel-chain audits and Go's separate best-effort core audit. Custodian
reach is checked through `admin_can_reach`; the canonical call has the live grant
predicate in its statement. SQL seam: `tests/rust_compliance_chat_holds.pg`.
The same oversight wrapper calls `chat_ediscovery_search` with the separate
`chat.ediscovery` grant, preserving canonical result binding and channel audits;
its raw JSONB result reaches the Go-compatible HTTP compactor unchanged.

The #291 chat oversight wrapper also admits `export`: current live
`chat.ediscovery` gates `chat_ediscovery_export_begin` in the same statement;
its mandatory export chain/search and optional core audit commit before the
Rust worker opens its read-only artifact snapshot. No content is streamed from
an ambiguous COMMIT result.

### Rust Compliance retention policy transactions (#290)

`rust_compliance_retention_create`, `rust_compliance_retention_update` and
`rust_compliance_retention_delete` mirror frozen Go's retention policy transactions.
Each takes the verified actor/domain authority, carries the domain predicate in
its mutation, and commits returning-row audit images atomically. Updates also lock
the scoped pre-image. Global policies are visible but immutable to domain admins;
global grants may target a request-selected domain. See
`reducers/rust_compliance_retention_*.sql` and `suite_chat` group
`retention_audit`.

`rust_compliance_log_retention_set` (#290) preserves Go's four ordered config
upserts atomically; existing system_config triggers own their config_changed
notifications. The verified actor admits the global admin mutation. No audit,
state bump or additional notification is invented. Prune reuses prune_log_tables.
`rust_compliance_log_prune` invokes `prune_log_tables` and propagates execution
failures so failed prunes roll back and return 500 (#219).

`rust_compliance_audit_policy_set` (#290/#437) owns the global policy update and
verified-actor core audit atomically; audit failure rolls back the policy change.

Use `tests/rust_retention_audit.pg` and `suite_chat` group `retention_audit`
for ownership, transaction and HTTP checks on these six #290 reducers.
The existing `content_purge_messages` is reused unchanged.

### Rust conditional access transactions (#313)

In V036, `setjoin_app` reads `public.ca_runtime_policies` in ascending
priority order. This read-only security barrier view exposes only evaluator
fields for nondeleted `on` and `report_only` policies. The app has no direct
access to `conditional_access_policies`, `ca_signin_log` or their sequences.
The append-only log retains forced RLS with no policies.

`ca_policy_impact`, `ca_policy_promote`, `ca_coverage_report`,
`ca_signin_log_append` and `ca_signin_log_prune` are worker-only invokers.
Each pins `search_path` to `pg_catalog, public, pg_temp` and checks
`rls_caller_is_privileged()` before any work. An unprivileged caller gets
`42501` even with a stale grant. See the separate [lockout checks](#conditional-access-reachability-serialization-v222).

The auth service attempts one [sign-in append](reducers/ca_signin_log_append.sql)
on the worker connection. A failed append leaves the decision unchanged.
For `from_signin`, the simulator checks the actor's organization-wide
`access.policy_read` or `access.policy_write` grant in the same `AdminRead`
statement that reads the log.

`rust_ca_policy_save` (`rust_ca_policy.sql`) calls `ca_policy_upsert`
and optionally `set_session_control` in one transaction. BZ098 rolls the
upsert back. Each reducer owns its audit and `ca_notify_policy_change`.
Soft deletion, restoration, restoration from audit, reordering and
promotion call their existing reducers.

[Policy impact](reducers/ca_policy_impact.sql) counts matching sign-ins by
decision. Repeated blocks by one user increase `would_block` once per event.
`distinct_users` includes users whose only outcome was step-up or notification.
The blocked list counts each blocked ID once. It samples the lowest 200 IDs
and includes every affected administrator separately. Both lists use the
invoker's visibility of user records. A missing, nonpositive or invisible
blocked identity raises SQLSTATE `22000` even outside the sample.

The worker calls `rust_ca_policy_impact_reach` in the same statement.
The function rejects unprivileged callers with SQLSTATE `42501` even if
a stale grant permits execution.
Only an organization-wide grant can pass for a missing policy. Scoped
admins need reach to the current target. For a list they also need reach
to every blocked person in that window, including prior targets. GET accepts
policy read or write grants. Promotion preview requires write grants.
Deny the entire list when any person is out of reach.

[Promotion](reducers/ca_policy_promote.sql) takes the authority lock before
locking the policy row. It checks the locked policy for administrator
lockout before counting events and people over seven days in one query.
A successful transition returns the distinct blocked population in `would_block_users`. The audit
snapshot keeps the historical number of blocked sign-ins. An already-on
retry returns zero with no new audit or notification. Missing or off policies
raise `BZ081`. The HTTP adapter still requires an explicit confirmation.

`ca_named_location_set` writes `cidrs` to `ip_ranges` and replaces both
range and country arrays. Deletion sets `deleted_at`. Restore can fail
when an active row already owns the name. `ca_auth_strength_set` writes
`combinations` to `requirement`. Built-in changes raise BZ094. A custom
delete leaves the row unchanged, audits `ca_auth_strength_delete_noop`
and notifies. See [conditional access](../server/crates/domains/conditional-access/DOX.md#console-reports-and-risk-314-760)
for HTTP fields and tests.

### Rust JMAP Mailbox batch (#316)

`reducers/jmap_mailbox_set_batch.sql` applies create, update and destroy
in one transaction and uses a right-biased result merge. The
verified mailbox is passed to every existing reducer; empty objects still
invoke their phase, absent/empty destroy does not. Infrastructure errors roll
back all phases. No audit row or additional state bump is introduced.
`tests/jmap_mailbox_set_batch.pg` checks atomic rollback and foreign folder writes;
the gateway tests check committed rows and tag-channel notifications.

## Rust JMAP native discovery (#316)

`reducers/jmap_session_device_register.sql` is an invoker
adapter around `offline_device_register` that preserves the caller's
authenticated `app.current_user_id` and `app.current_mailbox_id` GUCs (`#260`)
so native discovery device registration succeeds under `setjoin_app` RLS.
Gateway coverage is in `tests/jmap_other.rs`.

## Rust JMAP Identity batch (#316)

`reducers/jmap_identity_set_batch.sql` applies the same three-phase wrapper to
Identity/set: alias edits and users.updated_at commit with all phases, or all
roll back. Gateway `suite_serial_mailsec_jmap` case
`jmap_other::identity_set_database_fault` cancels the final phase and
checks that alias and user state remain unchanged.

### Rust identity password login (#112)

`rust_identity_login_mint` wraps the local authentication fence,
credential-version check and refresh-anchor insertion in one transaction.
`rust_identity_signin_record` keeps the separate best-effort, user-scoped
login-event transaction. Neither adds a state bump or notification.
See the [identity contract](../server/crates/domains/identity/DOX.md),
`tests/rust_identity_login.pg` and the [login cases](../server/tests/conformance/identity-login/README.md).

### Rust identity device bootstrap (#333)

`reducers/rust_identity_device_register.sql` reproduces device.RegisterDevice's
user-scoped upsert and checked registration event in one call. Metadata repeats
preserve the stored encrypted secret; only first creation returns created=true.
No schema/seed changes. `tests/rust_identity_device_register.pg` checks ownership,
repeat behavior and event-failure rollback. The HTTP tests verify complete
rows and decrypt the envelope against the secret returned to its proven owner.

### Rust device check-in (#341, #345)

`reducers/rust_device_checkin.sql` is the accept side of device trust after the
Rust proof seam: worker-owned `SECURITY DEFINER` with pinned `search_path`,
running `mdm_effective_policy` before any write, at most 100 request-ordered
`mdm_checkin_event_append` calls (NULL aborts; the cap is an owner-approved
security fix), and an R3-scoped `UPDATE public.devices SET last_seen = now()
WHERE id = p_device_id` so the proven device's `last_seen` advances under
`setjoin_app` FORCE RLS (#345). The whole event batch commits atomically.
See the [device cases](../server/tests/conformance/identity-device/README.md).
`tests/rust_device_checkin.pg` covers definer
posture/ownership/ACL, layering, ordering, R1–R3 `last_seen` isolation, cap,
wipe, abort (verifying failed check-ins leave `last_seen` untouched), and the
accepted revoked-mid-flight residual.

### Rust identity refresh (#332)

`rust_identity_refresh` reproduces frozen RefreshTokens' person/anchor locks,
admission, 30-second grace successor selection, principal integrity checks and
all-session reuse/disable revocation. A proposal read and exact write-time
recheck keep Rust JWT signing outside SQL without publishing stale metadata.
The signed token hash is the narrow credential lookup key; every successor
write binds the verified principal. No refresh state bump/notify exists except
the existing revocation reducer's effects. Public seam proof:
`tests/rust_identity_refresh.pg`, plus the auth HTTP/effect oracle.

Refresh publication also inserts the existing opaque Rust commit marker from
`app.rust_operation_id`, set transaction-locally by the user-command executor.
This is RLS-exempt system metadata, not a user-data effect or a credential. The
same operation lock protects fresh-authority outcome lookup.

### Rust identity credential writes (#332)

`rust_identity_password_write` owns the local identity fence, exact stored-hash
and history proposal recheck, credential/history write and existing all-session
revocation boundary. Ordinary change uses the verified JWT email; reset uses its
uid and deliberately leaves history and must_change_password unchanged. An
exception subtransaction rolls all business effects back together while keeping
Go's fence/internal/revocation error projections. The reset single-use marker is
a separate earlier statement by Go's contract. `tests/rust_identity_password.pg`
proves both modes, isolation, audit, notify and opaque receipt effects.

### Rust TOTP transactions (#334)

`rust_identity_totp_remove` owns the factor removal transaction. Its verified
user/session and presented proof hash constrain consumption in the same predicate;
the person/users fences serialize factor work. Wipe, generation and success audit
commit together, with no mailbox state/notify added. Refusals preserve the proof.
The auth transport owns separate best-effort refusal audits and explicit COMMIT.
Check `tests/rust_identity_totp_remove.pg` and the [MFA cases](../server/tests/conformance/identity-mfa/README.md).
The shared TOTP cycle uses a fenced read through Rust's audited HMAC followed
by `rust_identity_totp_cycle` inside the same user-scoped transaction. The
reducer owns all replay/counter/lock writes; no user-data mutation runs in Rust
between read and write. The dedicated cycle pgTAP and MFA HTTP corpus pin the
fifth-failure status and the subsequent locked refusal.
`rust_identity_totp_setup` stages the pending secret and binds its possession grant
without changing the active factor. The whole tuple and durable revocation are
checked under person/users fences. Resume retains the pending ID, secret and TTL.
Its pgTAP fixture checks preservation of the active secret and generation.
Session confirmation and bootstrap preparation/confirmation reducers retain the
same fences through audited Rust code validation. Bootstrap failure accounting
is distinct: its fifth failure returns locked immediately. Signed identity and
credential-version fences precede bootstrap artifact changes. Successful
bootstrap activation, consumed proof, audit and refresh anchor share one commit;
ordinary verify's cycle and `rust_identity_mfa_mint` remain separate Go commits.
Opaque operation receipts contain only system outcome metadata. Corresponding
`rust_identity_totp_{confirm,bootstrap_setup,bootstrap_confirm}.pg` and
`rust_identity_mfa_mint.pg` exercise the reducer seams.
Password-login bootstrap publication uses `rust_identity_mfa_bootstrap_grant`:
current proved hash and local person fence, cohort read, and C2/C3 grant replacement
share one commit. C1 receives no password grant. Its pgTAP proves stale credential
refusal and owned token/JTI binding. The ordinary TOTP challenge has no DB write.
TOTP grant-binding statement failures return a generic 500. Staging
failures return `totp setup failed`. The HTTP fault tests check both
rollback paths in session and bootstrap setup.

### Rust possession issuance (#336)

`rust_identity_possession_read` holds the frozen person/users locks through the
Rust password check; `rust_identity_possession_issue` commits its budget and
hash-only session grant together. Ownership is the verified session principal,
never a body identity. Password-grant audit is Go's independent best-effort tail.
No state bump or notify is added. Lost COMMIT returns an opaque operation ID
without publishing the grant. Detailed contract: `server/crates/domains/identity/DOX.md`.

The TOTP issuer uses `rust_identity_possession_totp_read` and
`rust_identity_possession_totp_issue`: shared cycle and grant commit together
under the same person/users fences. Evaluated failures commit their counter;
bookkeeping errors roll back. A foreign/revoked target rolls back the accepted
cycle. Frozen Go adds no audit or notification at this issuance seam.

Recovery-code regeneration (#336) uses `rust_identity_possession_consume` under
the canonical fences before generating hashes. Missing/mismatched proofs commit
only Go's owned mismatch cleanup; a dead proving factor restores its proof.
`rust_identity_backup_generate` replaces the hashes, advances generation and
writes the checked audit inside that same transaction. Hash-generation or later
statement failure rolls the proof consumption back; no code escapes Unknown.

Native approval-device registration (#336) calls
`rust_identity_native_register`: canonical possession consumption, deployment-key
PGP encryption, device insert, generation and checked audit share one transaction.
The verified access proof supplies user/JTI/family, never request user_id.
Registration refuses impersonation and accepts only uncompressed on-curve P-256
keys through the maintained codec/curve implementation before the transaction.

### Rust native push approval (#336)

Native push approval (#336) resolves the nonce/device capability, then
`rust_identity_push_approval_read` locks both rows with the same owner predicate.
Audited P-256 verification covers the locked user and session, the exact code,
nonce and time window. `rust_identity_push_approval_finish` owns the approval,
wrong-answer increment and three-strike burn; a burn never sets approved_at.
## Rust WebAuthn transactions (#335)

`rust_identity_webauthn_fence` takes the existing person/users locks and checks
established-session durable revocation. `rust_identity_webauthn_begin` peeks the
full owned proof tuple (JTI, operation, scope, family, factor generation), returns
a live binding unchanged or refuses a dead binding, and atomically initializes
the stable handle, binds the proof and replaces the owned registration ceremony.
No audit, mailbox bump or notification is added to Go's transaction. Invoker
security and the auth executor preserve credential/user scope. Frozen Go remains
unchanged; the Rust front-door HTTP/effect oracle tests the public behavior.
Detailed profile: `server/crates/domains/identity/WEBAUTHN.md`.

`rust_identity_webauthn_registration_read` retains that fence across the audited
Rust verification callback. `rust_identity_webauthn_finish` repeats the full
ceremony/grant predicates, consumes both, applies the owner-scoped credential
upsert, advances factor generation once and inserts the checked audit in one
transaction. Foreign credential collisions and write/audit failures roll all
of it back. Go's proving-factor-dead refusal preserves both rows; a mismatched
grant after a live ceremony commits the ceremony consumption and owned mismatch
cleanup, matching Go's actual ordering. Independent refusal audit stays outside.

`rust_identity_webauthn_revoke` repeats owner, target, operation, JTI, scope,
family, expiry and generation predicates under the same person/users fence.
Dead proving factors and missing targets preserve the proof. Tuple mismatches
burn only the authenticated actor's grant; success atomically revokes, advances
factor generation, deletes grants proven by that credential, and audits once.
No WebAuthn reducer bumps mailbox state or emits notifications.

### Rust account recovery budget (#336)

`rust_identity_recovery_budget` composes worker-only acquire/record accessors in
one invoker transaction. The server-resolved credential principal selects the
account; count, fixed window and first-refusal result commit together. Expired
windows reopen at one, refusals increment without extending the window, and
errors fail closed before challenge dispatch or verification. Independent
first-refusal audit retains frozen Go ordering. No schema or Go runtime changes.

### Rust recovery push (#336)

`rust_identity_recovery_push_read` acquires the worker-only account lock before
an owned, live `forgot-password` challenge row. Rust retains that transaction
through audited constant-time answer verification; `rust_identity_recovery_push_finish`
commits the challenge consume/increment/burn and account reset/failure together.
Locked requests count without extending the horizon or touching a challenge.
Purpose mismatches commit only the account's zero-count acquisition. Errors fail
closed; unknown COMMIT never releases a reset token. No audit/state/notify is added.

### Rust WebAuthn possession (#336)

`rust_identity_possession_webauthn_begin` holds canonical person/users fences,
checks durable revocation, C1, WebAuthn lock and owned target, then replaces the
owned management_assertion ceremony. It stores only the challenge hash and full
session/pending tuple. It consumes no grant and emits no audit/state/notify.
The same invoker/verified-user posture as the existing WebAuthn reducers applies.

`rust_identity_possession_webauthn_read` keeps the user fence while Rust verifies
the owned ceremony's current UV keys. The finish reducer owns failure/reset
accounting and atomic ceremony consume + full-tuple grant replacement. Malformed
proofs and locked/invalid-target guards leave state unchanged. A missing ceremony
or later statement failure restores all changes in the publishing subtransaction.

### WebAuthn login replay and pending revocation (#336)

V277 adds `webauthn_login_replays`, an owned hash-only store with FORCE RLS;
legacy signed Go login cookies lack expiry, so claims persist until user cascade.
`rust_identity_webauthn_login_claim` rechecks enabled identity and live public key,
serializes the counter and single-use challenge claim, and updates both atomically.
Zero counters remain valid only with a new challenge. The separate MFA mint
rechecks durable pending-token revocation under the existing identity fence.
These owner-approved fixes of 2026-11-05 add no worker or mailbox
notification. Check `tests/rust_identity_webauthn_login_claim.pg` and
the [WebAuthn cases](../server/tests/conformance/identity-webauthn/README.md).

### TOTP time-step claims (#336)

V278 adds `totp_counter_claims` (one row per user: factor-key SHA-256 and highest
accepted counter) with FORCE RLS on `app.current_user_id`, owned by `setjoin_owner`.
Alongside the 30-second `last_totp_used_at` check, `rust_identity_totp_cycle`
takes the Rust-verified counter and factor hash, refuses a counter at or below the claim for
the same factor (a new factor starts fresh), and without a claim refuses counters at or
below the last-use step plus one, then upserts the claim under the user row lock in
the same transaction as the cycle. Confirm/bootstrap-confirm seed the claim.
Unbound proofs raise 22023. For #498 (2026-11-05) check
`tests/rust_identity_totp_counter.pg` and `suite_auth_catalog` group
`mfa_oracle` for elapsed and rolling-window replay.

### Boot config-secret batch (#415)

`boot_config_secret_apply` applies EK01 values/flag repairs under startup-held
`system_config` row locks. The Rust boot adapter authenticates every existing
candidate before calling it; connector and named-key transactions stay separate.
Org-wide configuration, invoker privileges, no role switch or new audit/notify.
The database seam in `tests/boot_config_secret_apply.pg` proves batch rollback and
flag-only preservation. The [boot tests](../server/crates/boot/DOX.md)
check startup effects and decrypt fixture ciphertexts.

`rust_identity_refresh` (rotation grace refuses a revoked/expired rotated parent, #490) and
`rust_identity_password_write` (credential row keyed on the signed uid, never the signed email,
#490) carry owner-approved security fixes of 2026-11-05; tests: `server/bins/auth/tests/secfix3.rs`.

## Rust OIDC Provider transactions (#120)

`rust_identity_oidc_consume` mirrors frozen authserver's code lookup/deletion
transaction. A presented hash supplies only a candidate owner; transaction user
scope and the same hash/user predicates gate the locked read and DELETE. An
incomplete, expired, foreign or consumed code returns no row. Rust commits before
PKCE, client and redirect validation because Go does. No audit, state bump or
notification is invented. Caller receipts are opaque infrastructure metadata.
Verification: `tests/rust_identity_oidc.pg`, plus the native auth HTTP oracle.

OIDC refresh rotation (#120): `rust_identity_oidc_rotate` repeats the proved user's
GUC/client/hash under FOR UPDATE, inserts the successor, attaches its new hash
and revokes the predecessor atomically. No audit/state/NOTIFY is invented; error
phase HINT metadata preserves Go's HTTP error prefix. `rust_identity_oidc.pg`
checks both consumption and refresh ownership/single-use behavior as setjoin_app.

OIDC refresh families (#523, owner-approved security fix 2026-11-05): V279 adds
`oidc_tokens.refresh_family` / `refresh_family_expires_at`. `rust_identity_oidc_rotate`
inherits both, caps each successor's 30-day refresh window at the family's 90-day
absolute lifetime and refuses an expired family; `rust_identity_oidc_reuse` revokes every
live token of the family when an already-rotated or revoked refresh hash is presented
again (same proved user/client, one transaction). R1-R3: both repeat the proved user
GUC and the user/client predicates in every statement; `oidc_tokens` has no RLS policy yet (#525: staged, see below). Tests: `tests/rust_identity_oidc.pg`,
`bins/auth/tests/oidc_secfix7.rs`.
Both reducers take `pg_advisory_xact_lock(hashtextextended('oidc-family:'||family,0))` before touching the family, so a concurrent rotation's successor cannot survive a reuse revocation. `rust_identity_oidc_consume` now also takes `p_client_id` (V279 drops the old 2-argument overload). 

The worker-owned DEFINER reducers of `rust_identity_oidc_lookup.sql`
(#525) read `oidc_tokens` using the presented credential. The refresh
anchor, token owner and revocation target lookups return only what the
token endpoint needs. The caller repeats the derived user as scope.
[V288](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql/dbschema/V288__wave18c_root_auth_force_rls.sql) enables and forces
RLS. `oidc_tokens_app_all` checks `app.current_user_id` for both reads
and writes. See `tests/rust_identity_oidc_lookup.pg` and the
[provider contract](../server/crates/domains/identity/OIDC.md).

### Device, quarantine and Exchange scope (#511)

Owner-approved security fixes 2026-11-05 (ARCH-029 exception). `exchange_assessment_domain_authorized`
uses `COALESCE(domain_override, group domain_scope)`. `rust_device_enroll_transition(.., p_in_scope)` and
`rust_offline_command(.., p_reach)` take the caller's `admin_can_reach_perm` result, computed in the
mutating statement from the stored device owner, and answer an out-of-reach device like a missing one
(old arities dropped). `rust_offline_devices_pending(actor)` is the reach-filtered approval queue.
`rust_mailsec_quarantine_release|reject` apply `admin_can_reach_perm(security.write)` in the UPDATE's
WHERE when `p_admin`. Lazy plaintext device secret resealing (`rust_device_secret_reseal`) was
retired in `#758`; device HMAC verification requires a sealed `hmac_secret_enc` envelope. Tests: the existing
`rust_device_enroll_transition.pg` / `rust_offline_command.pg` (refusal cases added) and gateway
`secfix5.rs`.

## OIDC RP settlement (#340)

`rust_identity_rp_settle` owns the frozen profile/entitlement transaction before
first-party mint. `rust_identity_rp_mint` repeats the resolved local/normalized
identity fence and persists only the owned refresh anchor. The external assertion
must pass audited token crypto, flow nonce, verified email and bounded groups
before either call. HTTP identity fields never select the actor. Independent
login/session logging remains Go's best-effort tail. Proof: `rust_identity_rp.pg`.

The RP link wrappers retain the existing one-use elevation/authorized-link
reducers. Finalization also owns strict mapping and normalized grants in the
same transaction, including original identity_link NOTIFY and link events.
RP mint and link transactions do not issue operation receipts.
`rust_identity_rp.pg` verifies successful consumption and failed-mapping rollback.

Startup RP client-secret lazy resealing (`rust_identity_rp_reseal`) was retired in `#758`;
unsealed plaintext RP `client_secret` values fail closed read-only in `setjoin_identity::rp::Registry`
(tested in `rp_secrets`).

### Rust Microsoft migration projection (#446)

`rust_migration_apply_aux_object` executes the auxiliary source-object projection
transaction in one worker-owned reducer call (#446, #317). Provider fields cannot select a target:
mailbox, user and calendar come from the migration job. Existing begin/complete
reducers own replay and source-operation records; `jmap_calendar_event_set_create`
(fixed in #317 to return created event IDs directly rather than `calendar_import_ics`'s
summary) and `jmap_contact_set_create` own projection, state bumps, and notify.
Worker-only (#536, owner-approved 2026-11-07): it and `migration_aux_object_begin`/`complete`
take a caller-chosen job id, so their ACL is the `security_event_enqueue` form (owner
`setjoin_worker`, EXECUTE only to the worker), not `apply_worker_ownership` (which grants
`setjoin_app`). pgTAP asserts it; the runner already uses the worker credential.
Verification: `tests/rust_migration_apply_aux_object.pg`; full provider contract:
[`MICROSOFT.md`](../server/crates/domains/mailboxes/MICROSOFT.md).

## Rust SAML link begin (#341)

`rust_identity_saml_link_begin` calls the existing worker-owned
`identity_auth_link_elevation_begin` for kind `saml`. The verified session
supplies the user. The cookie/JTI/hash must match the same live owned session. No flow cookie or
AuthnRequest is published after an unknown COMMIT.

## SAML ACS (#546)

Owner-approved feature 2026-11-08 (#534); frozen Go never had a working ACS. V281 adds
`saml_sp_registrations.allow_idp_initiated` (default false) and `saml_assertion_replay`
(registration, kind `assertion`/`request`, SHA-256 of the ID, `expires_at`). The table has
no user data and FORCE RLS with a `setjoin_worker`-only policy (provision-roles.sql re-grants table
privileges, so row security is the denial: `setjoin_app` sees no row and cannot insert);
Go never references it. `rust_identity_saml_consume` (SECURITY DEFINER, worker-owned via
`apply_worker_ownership`) inserts the request ID then the assertion ID with
`ON CONFLICT DO NOTHING` in one call and returns `consumed`, `replayed`, `invalid` or
`unknown_registration`; rows live until the assertion's NotOnOrAfter plus skew and the
call purges up to 100 expired rows. `rust_identity_saml_link_finish` is the SAML
counterpart of `rust_identity_rp_link_finish`. It consumes the session-bound
elevation and commits the link, mappings, grants and notifications together.
Neither SAML link step writes an operation receipt.
A link-purpose assertion is verified at the ACS but never mints: `rust_identity_saml_link_hold`
stores its subject/groups in `saml_link_completions` (same worker-only RLS, 2 minutes, one row per
link flow) and `rust_identity_saml_link_take` releases it once, for that flow only, to the
same-site completion request that carries the Strict cookies.
Session minting, settle, JIT and resolution reuse the kind-parameterized OIDC reducers
(`identity_auth_resolve`/`identity_auth_jit`/`identity_source_provider_bind`).

## OIDC RP security fixes (#547)

Owner-approved 2026-11-05. `rust_identity_rp_settle` no longer rewrites `users.email` to the
IdP-asserted address (the argument stays for the contract, unused; Go never calls this
reducer). V282 adds `oidc_link_completions` (provider key, flow, issuer, subject, groups,
SHA-256 token hash, two minutes; FORCE RLS, `setjoin_worker` policy only, like V281's
`saml_link_completions`): a link-purpose OIDC assertion that verified at the cross-site
callback is held by `rust_identity_rp_link_hold` and released once, for that provider and flow,
by `rust_identity_rp_link_take` to the same-site completion request. Frozen Go never
references the table or the reducers.

## Rust shared identity unlink (#341)

`rust_identity_unlink` invokes unchanged `identity_auth_unlink` with the verified
session owner. Unlink is an ordinary write without a durable receipt. Ownership checks, alternate recovery, detach generation, grant and
session/token revocation, audit and notifications remain in the existing reducer.
No request-owned user identifier or second mutation path is introduced.

## Rust identity self-service S/MIME (#494)

`rust_identity_smime_cert_delete` mirrors Go's owned certificate deletion and
conditional promotion in one invocation. Every mutation and survivor lookup
repeats the verified user predicate (user currency). The enclosing exception
block rolls back all changes before returning a fixed delete/promote phase;
the Rust decoder rejects a failure phase and rolls back its outer receipt too.
No SQL detail, extra audit, state bump or notification is introduced. The
transaction's public ownership/rollback contract is tested by
`tests/rust_identity_smime_cert_delete.pg` and `suite_admin` group `identity_self_service`.

`rust_identity_smime_cert_default` checks the chosen certificate against the
verified user and updates only that user's flags. Lookup/update exceptions roll
back the whole switch, return fixed phases, and cause the caller's receipt to
roll back. Its pgTAP contract includes foreign reach and an injected update fault.
## Rust SMTP inbound security transaction (#526)

`rust_smtp_inbound_security` mirrors frozen Go's `storeAndDeliver`: resolve the
recipient's distribution group, check/hold moderation, or call
`smtp_inbound_deliver` and quarantine every condemned copy before commit. A held
condemned post returns deferred without parking an approval that could replay it
uncondemned. Group copies are selected by raw ref, Message-ID and current insertion
transaction status, including member subtransactions. Single-copy ownership comes
from the reducer's returned message; `quarantine_message` enforces each resolved
mailbox in its mutation. Request-supplied identity keys never supply ownership.
Only `setjoin_worker` can execute this cross-tenant transport function; the exact
signature is a `scripts/provision-roles.sql` carve-out so reprovisioning preserves
the app denial after its broad compatibility grant. The Rust
listener acknowledges only after COMMIT; rejected/deferred outcomes roll back.
`tests/rust_smtp_inbound_security.pg` checks ACL, recipient-derived scope, tag/audit/
state effects and rollback on a forced quarantine failure. Toggle-ON TCP/outbound
peer tests are in the [SMTP pipeline](../server/crates/protocols/smtp/src/inbound/DOX.md).


## Rust SMTP iMIP transactions (#526)
`reducers/rust_smtp_imip.sql` preserves Go's independently committed request rate
charge before import. #544: the gate takes the delivered envelope recipient and
accepts only a body attendee who owns the mailbox it resolves to (alias, mailbox
address or catch-all as `deliver()` resolves it); the user/primary mailbox derive
from that attendee and the rate charge follows only a match; apply re-proves ownership. Occurrence cancellation locks the target
under recipient mailbox, UID and authenticated organizer. [SMTP authentication](../server/crates/protocols/smtp/src/inbound/DOX.md#imip)
binds occurrence REQUEST and CANCEL to the organizer or an authorized
SENT-BY sender. A calendar write or admin grant applies only to one public
occurrence. Series REQUEST and CANCEL require the organizer or an active
`manage_calendar` or `full_access` mailbox delegate. Lock the involved
mailboxes in ID order before calendars and take event write locks directly.
A known UID must match the stored organizer. Both preserve the supplied sequence and
suppress invitation egress. A stale REQUEST cannot undo cancellation. REPLY
matches the exact override first, ignores stale or cancelled instances and
preserves organizer sequence, as does local RSVP.
These cross-tenant transport functions belong only to `setjoin_worker`, including
after role provisioning. No schema change. Proof: `tests/rust_smtp_imip.pg` and
`setjoin-smtp` target `suite_misc` group `session::imip` for socket, row and notification checks.

Deploy wizard fence (#542, owner-approved security fix 2026-11-05): V280 adds
`deploy_remote_fence`, a Rust-only singleton row (`id boolean` PK, `fenced_at`,
`actor_user_id`, `detail`; no user data, so no per-user RLS) written when a cancelled
deployment leaves a remote command's termination unconfirmed. Frozen Go never references it
and its `deployment_steps` statements are unchanged. An operator resolves the fence with
`DELETE FROM deploy_remote_fence` as the table owner (`setjoin_owner`): `setjoin_app` and
`setjoin_worker` hold only SELECT, INSERT and UPDATE.

## Group membership invalidation notifications (`V285__group_membership_notify.sql`, #542)

`V285__group_membership_notify.sql` adds `AFTER INSERT OR UPDATE OR DELETE` triggers
emitting `app_notify('group_membership_changed', ...)` on `user_group_members`,
`directory_group_invalidations` (`{"user_id": ...}` or `{"all": true}` when
`user_id IS NULL`), `distribution_group_members` (`{"user_id": ...}`), and
`AFTER UPDATE OF is_dynamic, scim_external_id, usable_as_admin_scope` on
`distribution_groups` (`{"all": true}`). `setjoin_authz::groups::GroupResolver`
subscribes via `DB_DIRECT_DSN` (`listen` / `listen_watch`) with subscribe-before-refresh
invalidation. Proof: `tests/group_membership_notify.pg`.

## Blob GC (V292-V293, #550-#551)

`V292__blob_mark_and_sweep_gc.sql` introduces expand-only companion GC tables (`blob_gc_state`, `blob_gc_shadow_runs`, `blob_gc_shadow_discrepancies`, `blob_gc_config` — all `ENABLE`+`FORCE ROW LEVEL SECURITY` with zero policies and worker-only ACLs restated in `scripts/provision-roles.sql`), partial 64-hex root-lookup indexes matching `blob_has_live_reference()` 1:1 (enforced by `config/blob-reference-manifest.json` + `scripts/guards/check-blob-reference-manifest.sh`), and `reducers/blob_gc.sql`. `V293__retire_blobs_refcount_cutover_gc.sql` (#551) completes the Wave 2.4 contract-and-cutover phase: drops the 6 legacy `blobs.ref_count` / `blob_cleanup_queue` triggers & functions (keeping V235 `trg_blob_user_charge_inc/dec` and V114 `trg_drive_chunk_zero_ref`), drops `public.blobs.ref_count` and `public.blob_cleanup_queue`, retires `blob_gc_shadow_reconcile`, flips `blob_gc_config.mode = 'live'` under non-superuser `setjoin_owner` (`NOBYPASSRLS`) via `NO FORCE`/`FORCE ROW LEVEL SECURITY`, adds set-based owner/worker-callable `blob_live_catalog()`, adds `blob_gc_reactivate_v2()` (proactively scheduling 60s `blob.promote_verify` on `purging` reactivation), and adds app-callable `blob_promote_recover_enqueue`/`complete` (`tmp/blob-upload/*`). Rollout requires mandatory 2-step sequencing: run Wave 2.3 (#550) binaries on `V292` with `BLOB_GC_MODE=shadow` to verify zero discrepancies, then drain old replicas, apply `V293`, and start Wave 2.4 (#551) binaries with `BLOB_GC_MODE` unset or `live` (rollback boundary per ARCH-019 requires restore from pre-V293 backup). `public.feature_toggles` has zero `blob_gc` rows. Proof: `tests/blob_mark_and_sweep_gc.pg`, `tests/blob_refcount.pg`, `tests/blob_upload_account.pg`.

## Two-tier search freshness fencing & optional `pg_bigm` (`V297__search_two_tier_optional_pg_bigm.sql`, #556)

`V297__search_two_tier_optional_pg_bigm.sql` probes `pg_available_extensions` for
optional `pg_bigm` inside an exception-trapped `DO` block (never failing on Xinchuang,
managed PostgreSQL, or clusters without `pg_bigm`) and creates `gin_bigm_ops` indexes
only when `pg_bigm` is present. It adds two worker-only `system_only` freshness-fencing
tables — `public.search_dirty_keys` (preserving composite `(id, received_at_us)` mail
keys and reserved `sub_id`) and `public.search_index_watermarks` — both with
`ENABLE`+`FORCE ROW LEVEL SECURITY`, zero policies (deny-all to `setjoin_app` and
`PUBLIC`), `OWNER TO setjoin_owner`, and `SELECT, INSERT, UPDATE, DELETE` granted only
to `setjoin_worker` (restated in `scripts/provision-roles.sql`). Zero `blobs` columns
and zero `feature_toggles` rows are added. Proof: `tests/V297__search_two_tier.pg` and
`server/crates/search/tests/two_tier_db.rs`.

## Content-addressed search extraction cache & indexing outbox (`V298__search_extraction_cache_and_outbox.sql`, #557)

`V298__search_extraction_cache_and_outbox.sql` adds two worker-only `system_only`
tables — `public.search_extracted_text` (content-addressed SHA-256 extracted-text cache
across `'blob'` and `'drive_file_version'` planes, capped at `<= 512 KiB`, non-`extracted`/
`truncated_limit` statuses constrained to `extracted_text IS NULL`) and
`public.search_index_outbox` (gap-free `bigserial` outbox with `processed_at`
settlement, `txid xid8`, and optional `action_id uuid` across all 5 search corpora) —
both with `ENABLE`+`FORCE ROW LEVEL SECURITY`, zero policies (deny-all to `setjoin_app`
and `PUBLIC`), `OWNER TO setjoin_owner`, and table/sequence grants restricted to
`setjoin_worker` (restated in `scripts/provision-roles.sql`), plus strictly additive
`search_index_watermarks.indexed_outbox_seq`.
Both `content_sha256` columns are classified `blobs_internal` in
`config/blob-reference-manifest.json` (never pinning deleted blobs). Worker-only
`SECURITY INVOKER` helpers (`reducers/search_extraction.sql`, embedded verbatim in `V298`)
enforce `BZ003` (`rolbypassrls OR rolsuper`): `search_extracted_text_gc_sweep` (cross-plane
check against both `blob_has_live_reference()` and `drive_file_versions`, preserving
Drive 30-day admin trash; wired into `BlobGcWorker::run_live`), `search_outbox_enqueue`,
`search_outbox_claim_batch` (`processed_at IS NULL` gap-free claim),
`search_outbox_mark_processed`, and epoch-safe monotonic `search_watermark_advance`
(rejects stale `EXCLUDED.epoch < w.epoch`), plus `IMMUTABLE`
`search_scheduled_action_doc_id(uuid)` and worker-owned `SECURITY DEFINER`
write-capture trigger `search_index_outbox_trg_fn()` attached to `messages`
(`BEFORE DELETE` for scoped cascading attachment tombstones + `AFTER INSERT/UPDATE/DELETE`),
`message_attachments` (direct deletes also re-index parent Mail), `chat_messages`,
`chat_message_revisions`, `chat_message_attachments`, `drive_nodes`,
`drive_file_versions`, and `scheduled_actions` (strictly inert until
`search_index_watermarks` is seeded under `SETJOIN_SEARCH_TIER2_ENABLED=true`).
Zero `blobs` columns and zero `feature_toggles` rows are added. Proof:
`tests/V298__search_extraction.pg`, `crates/search/tests/extraction_indexing_db.rs`,
and `bins/setjoind/tests/search_worker_db.rs`.

## eDiscovery provenance, lawful purge eviction & HA search leader (`V299__search_ediscovery_purge_and_ha_leader.sql`, #558)

`V299__search_ediscovery_purge_and_ha_leader.sql` adds the strictly additive
`ediscovery_searches.search_provenance jsonb` column and the worker-only
`system_only` table `public.search_leader_leases` (`ENABLE`+`FORCE ROW LEVEL SECURITY`,
zero policies, `OWNER TO setjoin_owner`, grants strictly to `setjoin_worker`,
restated in `scripts/provision-roles.sql`). Worker-only `SECURITY INVOKER` helpers
(`reducers/search_ha_leader.sql`, embedded verbatim in `V299`) enforce `BZ003`
(`rolbypassrls OR rolsuper`): `search_leader_try_acquire` (`FOR UPDATE SKIP LOCKED`
on `'search_writer'` with strictly monotonic `fencing_token` including same-node
expired re-acquisition), `search_leader_heartbeat`, `search_leader_release`
(immediate release preserving `fencing_token` monotonicity), `search_leader_current`,
`search_fenced_settle_batch` (atomic `FOR UPDATE` lease check + outbox settlement +
contiguous watermark advance in one transaction), `search_purge_enqueue`,
`search_ediscovery_complete_atomic`, and `search_ediscovery_complete_kql_atomic`
(single-transaction eDiscovery results + provenance + core `audit_write`), plus
`IMMUTABLE` `search_chat_revision_doc_id(bigint)` and worker-owned `SECURITY DEFINER`
`search_purge_evict_trg_fn()` attached to hard `DELETE`s on `messages`,
`message_attachments` (evicting both the attachment and its surviving parent Mail
for clean re-index), `chat_messages` (incl. revisions), `drive_nodes`,
`drive_file_versions`, and `scheduled_actions` (inert while
`search_index_watermarks` is empty). Zero `blobs` columns and zero
`feature_toggles` rows are added. Proof: `tests/V299__search_ediscovery_purge_ha.pg`,
`crates/search/tests/reauth_ediscovery_ha_db.rs`,
`bins/mailctl/tests/search_cli_db.rs`, and `bins/setjoind/tests/search_worker_db.rs`.

## Audit hash UTF-8 encoding (`V300__audit_row_hash_utf8.sql`, #181)

`V300__audit_row_hash_utf8.sql` replaces `::bytea` casts in both the V2 (`sha256`) and
V3 (`hmac`, including `app.audit_hmac_key`) branches of `public.audit_row_hash_v` with
`pg_catalog.convert_to(..., 'UTF8')` and re-asserts V087 ACLs idempotently. Titles or
notes containing `"` or `\` (escaped by `audit_canon` as `\"` / `\\`) no longer fail
with `22P02` (`invalid input syntax for type bytea`), while plain ASCII without
backslashes hashes byte-identically to the legacy formula so existing chains verify
unchanged. Proof: `tests/audit_row_hash_escape.pg` and `tests/audit_chain_v2.pg`.

## Auth event log security providers (`V303__auth_event_log_providers.sql`, #224)

`V303__auth_event_log_providers.sql` expands `auth_event_log_provider_check` to include
`'threat'`, `'rate_limit'`, and `'conditional_access'` so IMAP/protocol security denial
audit rows persist instead of failing check-constraint validation. Proof:
`setjoin-imap::hooks::threat_decisions_gate_login_in_gos_order`.

## Exchange assessment runs generation uniqueness (`V301__exchange_runs_drop_project_generation_unique.sql`, #216)

`V301__exchange_runs_drop_project_generation_unique.sql` drops `exchange_assessment_runs_project_id_generation_key` (`UNIQUE (project_id, generation)`). `generation` is a per-run optimistic-concurrency counter incremented on every `exchange_assessment_run_transition`, so a project-wide uniqueness constraint caused a `23505` collision whenever an earlier run transitioned past a newer run's initial generation. Proof: `tests/exchange_assessment_reducers.pg` and `exchange::transition_generation_clash`.

## TLS-RPT session aggregation (`V306__tls_rpt_sessions.sql`, #244)

`V306__tls_rpt_sessions.sql` promotes `public.tls_rpt_sessions` (and its three indexes `tls_rpt_sessions_date_idx`, `tls_rpt_sessions_domain_idx`, `tls_rpt_sessions_uniq_idx`) from archived `035_tls_rpt.sql` into the active schema with worker-only `system_only` `ENABLE` + `FORCE ROW LEVEL SECURITY` (zero policies, `OWNER TO setjoin_owner`, `REVOKE ALL FROM PUBLIC, setjoin_app`, `SELECT/INSERT/UPDATE/DELETE` + sequence `USAGE/SELECT` granted to `setjoin_worker`, restated in `scripts/provision-roles.sql`). Proof: `tests/V306__tls_rpt_sessions.pg`, `setjoind::tls_rpt_recorded`, and `setjoin-smtp::transport`.

V036 adds `policy_evidence jsonb NOT NULL DEFAULT '{}'`. Existing rows
keep their policy type and the empty object. New observations store exactly
two arrays of strings, `policy_string` and `mx_host`. SMTP prefers an
authenticated, nonempty TLSA set over MTA-STS in testing or enforce mode.
If neither applies, it records `no-policy-found` with empty arrays. SMTP
skips unrepresentable evidence without changing delivery.

SMTP lowercases ASCII domain letters for discovery and recording. The
unique index keeps `policy_domain`, `mx_host`, `mx_ip`, `result` and
`report_date` and adds `policy_type` and `sha256(jsonb_send(policy_evidence))`.
On conflict the writer requires equal evidence and one returned row. It
increments the count and fills only a null or empty `report_uri`.

For each domain, date and stored URI, the worker reports legacy and current
rows separately. It validates current reports before submission. Each
snapshot keeps its own `id:xmin:ctid` versions. The worker retires them
after HTTPS success or in the transaction that queues the report email.

## Agent Access Door foundation (`V307`, #719)

`V307__agent_access_foundation.sql` seeds `feature.agent_access = FALSE` (classifying it `'known'` in `feature_registry_classify`), creates `agent_org_policies` (`org_global` singleton with 30d/90d/14d grant TTLs and 15m/60m pending-action TTLs), `agent_grants` (`user_scoped`, `ENABLE` + `FORCE ROW LEVEL SECURITY` on `app.current_user_id`, SHA-256 `token_hash`), and monthly range-partitioned append-only `agent_audit_log` (`PARTITION BY RANGE (occurred_at)` with `agent_audit_log_default`, `ENABLE` + `FORCE RLS` SELECT+INSERT-only policies for `setjoin_app`, `trg_audit_append_only` (`BZ017`), zero cascade/restrict FKs to `agent_grants`, and direct-leaf `REVOKE ALL FROM setjoin_app` maintained by `create_monthly_partitions.sql` and `scripts/provision-roles.sql`). Proof: `tests/agent_access_foundation.pg`, `rls_full_matrix`, and `setjoind::agent_access`.

## Agent Access 2: OAuth 2.1 + PKCE + CIMD (`V308`, #720)

`V308__agent_oauth21.sql` widens `agent_grants.client_id` to 512 bytes for HTTPS CIMD URLs and creates `agent_oauth_clients` (`org_global`, `SELECT`-only for `setjoin_app`, restated in `scripts/provision-roles.sql`), `agent_oauth_auth_requests` (`user_scoped`, `ENABLE` + `FORCE ROW LEVEL SECURITY` on `app.current_user_id`, mandatory `code_challenge_method = 'S256'`), and `agent_oauth_refresh_tokens` (`user_scoped`, `ENABLE` + `FORCE ROW LEVEL SECURITY` on `app.current_user_id`). Reducers in `agent_oauth_*.sql` enforce single-use PKCE `S256` code burn, rotating grant-bound refresh families with reuse revocation of the entire family + bound `AgentGrant` without exception rollback, worker-owned `SECURITY DEFINER` CIMD cache upserts without un-revoking or clobbering admin allowlist rows, and cascading refresh revocation in `agent_grant_revoke.sql`. Proof: `tests/agent_oauth21.pg`, `rls_full_matrix`, and `setjoind::agent_oauth21`.

## Agent Access 3 & 4: Read-Only Mail, Calendar, Drive & Chat Reducers (#721, #722)

Read-only worker-owned `SECURITY DEFINER` query helpers (`agent_calendar_read.sql`, `agent_drive_read.sql`, `agent_chat_read.sql`) bind `p_user_id` / `p_mailbox_id` to `app.current_user_id` / `rls_mailbox_in_scope`: `agent_calendar_read.sql` enforces `jmap_calendar_event_get` / `jmap_calendar_event_get_shared` (`CONFIDENTIAL`/`PRIVATE` redaction); `agent_drive_read.sql` hard-excludes `classification IN ('secure', 'gxp')`, `chat_channel_id IS NOT NULL` (`DES-009`), and `meeting_id IS NOT NULL` (`DES-009` Extension) even when the caller has access; `agent_chat_read.sql` enforces `chat_channel_members` + `GUEST_HISTORY_FLOOR`, excludes `spam_quarantined`, and projects federation markers for `[EXTERNAL FEDERATED]` framing. Proof: `tests/agent_drive_chat_read.pg` and `setjoind::agent_access`.

## Agent Access 5: Safe `write_local` Reducers & Dual-Layer Audit Attribution (#723)

`drive_access_audit.sql` and `chat_access_audit.sql` (kept token-for-token identical per `check-audit-chain-parity.sh`) read `NULLIF(current_setting('app.current_agent_grant_id', TRUE), '')`, initialize `v_after := COALESCE(p_after, '{}'::jsonb)`, and merge `agent_grant_id` into `v_after` **before** computing `audit_row_hash_v(...)` so `verify_drive_audit_chain` and `verify_chat_audit_chain` remain `valid = TRUE` for both `p_after = NULL` and non-null `p_after`. Safe `write_local` reducers (`agent_mail_upsert_draft.sql`, `agent_mail_organize.sql`, `agent_calendar_propose_mutate.sql`, `agent_drive_write.sql`) enforce `app.current_user_id` / `rls_mailbox_in_scope`, attribute `mailbox_audit_log.details` and `drive_audit_log.after_state` with `agent_grant_id`, hard-reject moving to `Trash` or reading/modifying `Spam`/`Quarantined` tags, reject attendee-bearing calendar inputs and existing attendee-bearing events or shared-calendar mutations, and restrict Drive text drafts to `regular` unbound spaces (`classification = 'regular' AND chat_channel_id IS NULL AND meeting_id IS NULL`). Proof: `tests/agent_write_local.pg` and `setjoind::agent_access`.

## Agent Access 6: PendingAgentAction Confirmation Flow & `*:act` Tools (`V309`, #724)

`V309__agent_pending_actions.sql` creates `agent_pending_actions` (`user_scoped`, `ENABLE` + `FORCE ROW LEVEL SECURITY` on `app.current_user_id`), storing immutable canonical `payload JSONB` + `payload_sha256` snapshots, `tool_name`, `required_scope`, `summary`, `status` (`pending`, `executing`, `executed`, `rejected`, `expired`, `cancelled`, `failed`, `awaiting_org_approval`), and TTL `expires_at` clamped to `[60s, pending_action_max_ttl_seconds]`, plus fail-closed cascade-cancel triggers (`trg_agent_access_toggle_off_cancel` on `feature_toggles`, `trg_agent_org_policy_tighten_cancel` on `agent_org_policies`). The single-function pending-action reducers (`agent_pending_action_stage.sql`, `agent_pending_action_get.sql`, `agent_pending_action_reject.sql`, `agent_pending_action_claim_and_execute.sql`, `expire_and_purge_agent_pending_actions.sql`, `agent_pending_action_draft_snapshot.sql`, `agent_pending_action_trash_precheck.sql`) serialize concurrent staging per user via `pg_advisory_xact_lock(hashtextextended('agent_pending_actions:' || p_user_id::TEXT, 0))` + grant `FOR UPDATE` (< 10 open `pending` actions), hash sorted `message_attachments` digests alongside draft headers/body in `draftSnapshotSha256`, re-check `app.current_user_id`, execute claimed approvals inside a PL/pgSQL savepoint so `BZxxx` errors persist `status = 'failed'` while preserving dual-layer audit, classify `mail.external_send` approval holds as `awaiting_org_approval`, notify Webmail via `app_notify('agent_pending', ...)` + `emit_wakeup_bell('sync', ...:AgentPending)`, and provide worker-only `expire_and_purge_agent_pending_actions()` (30-day purge retaining `agent_audit_log`). `agent_grant_revoke.sql` and `agent_grant_widen.sql` cancel affected `pending` actions immediately. Proof: `tests/agent_pending_actions.pg`, `rls_full_matrix`, and `setjoind::agent_access`.

V311 (#762) makes Agent Access default ON. Disabling it through either `feature_toggle_set` or `agent_admin_feature_set` runs the same worker-owned trigger under FORCE RLS. The trigger cancels open pending actions and emits both the `agent_pending` notification and an `AgentPending` wakeup for each affected primary mailbox in the toggle transaction.

## Agent Access 7: Drive & Chat `*:act` Reducers (#725)

`agent_drive_act.sql` (`agent_drive_share_precheck`, `agent_drive_delete_precheck`) and `agent_chat_act.sql` (`agent_chat_post_precheck`) validate `drive_share`, `drive_delete`, and `chat_post_message` (`post`/`edit`/`delete`) before `PendingAgentAction` staging, enforcing `classification = 'regular' AND chat_channel_id IS NULL AND meeting_id IS NULL` (`DES-009`), rejecting guest grantees and `chat_message_attachments`/`meeting_recordings` (`BZ175`), and projecting `[EXTERNAL FEDERATED]` channel provenance (`Federated DM` / `Federated room`). `agent_pending_action_claim_and_execute.sql` re-evaluates Drive space classification/bindings under `FOR SHARE` at approval time (failing closed on reclassification drift), routes `drive.share` approval holds to `awaiting_org_approval`, delegates to `drive_member_grant` / `drive_folder_member_grant` / `drive_node_trash` / `drive_node_destroy` / `chat_message_send` / `chat_message_edit` / `chat_message_delete`, and adds `'message.send'` to `chat_audit_actions()` so `drive_audit_log` and `chat_audit_log` record `agent_grant_id` with intact `verify_drive_audit_chain` / `verify_chat_audit_chain` checksums. Proof: `tests/agent_drive_chat_act.pg` and `setjoind::agent_access`.

## Agent Access 9: Admin Portal Governance & Org Audit Export (`V310`, #727)

`V310__agent_admin_governance.sql` adds `audit_retention_days` (`0..3650`, default `365`) to `agent_org_policies` plus admin query indexes on `agent_audit_log (occurred_at DESC, id DESC)` and `agent_grants (created_at DESC) WHERE revoked_at IS NULL`, and pairs with `sql/reducers/agent_admin_*.sql` (`agent_admin_feature_set`, `agent_admin_policy_set`, `agent_admin_oauth_client_upsert`, `agent_admin_oauth_client_revoke`, `agent_admin_grant_revoke`, `agent_admin_overview_get`, `agent_admin_grants_list`, `agent_admin_audit_query`) for org-wide Agent Access governance, reach-checked emergency grant revocation, and `audit_policy`-governed audit query/export. Proof: `tests/agent_admin_governance.pg` and `setjoind::agent_admin_governance`.
