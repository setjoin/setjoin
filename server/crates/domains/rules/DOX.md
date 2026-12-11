# Rules and rule templates (F09, #329)

Frozen Go is the behaviour contract (ARCH-029/030). `rules.go`, `user_rules.go`
and `admin_templates.go` are the reference; the original 21 registrations mount at `/api`.
The HTTP seam and committed effects are tested by gateway target `rules`, using
immutable Go observations under `tests/conformance/rules/goldens`. The request decoder uses the shared `http-wire` field-name fold.

Personal rules take the actor and primary mailbox only from authenticated context;
reads and mutations constrain ownership and refuse transport rules. Admin rule
routes require live console/pipeline grants and org-wide authority. Templates are
org-wide governance data: their admin routes require the same live grants, while
the personal list applies enabled/per-user visibility filtering.

The source map's claim that Rules has no reducers predates the frozen tree:
`rule_config_create|update|delete|template_create` already own the admin writes.
Reuse their exact effects; do not add state bumps or notifications absent in Go.

Personal create is Go's single INSERT in a scoped, receipted command. It forces
the authenticated primary mailbox and `is_transport_rule=false`, enforces the
100-rule cap inside the locked transaction without an unlocked admission pre-read,
and emits no audit/state/notification. Decode preserves
field folding, duplicate/null semantics and raw program bytes; personal programs
are capped at 16 KiB/20 entries, names at 200 UTF-8 bytes, body at 64 KiB.
Personal update/delete keep the authenticated user in the mutation predicate and
exclude transport rules. Update retains Go's zero-value overwrites for omitted
scalars; absent programs retain their stored values. Explicit JSON null programs
are jsonb null. The foreign mailbox and transport fields in requests are ignored.
Retro apply reuses `rules_apply_retroactive` with the verified primary mailbox.
It enforces the three-active-sweep cap inside the locked transaction without an
unlocked admission pre-read, preserving Go's dedup behavior and typed problem
bodies (including the 429 title). Scheduler execution belongs to the
already ported scheduled-actions dispatcher; F09 adds no worker or cron task.

Admin create/update/delete call the canonical `rule_config_*` reducers in receipted
commands, preserving their atomic audit rows and actor-containment predicates
(`rule_config_update`/`rule_config_delete` also permit org-wide `mail.pipeline`
admins to update/delete NULL-mailbox transport rules, #267).
The admin rules tab uses `GET /api/admin/rules?forwarding=1` for a nullable saved keep-copy preference. The key is present only on programs that the editor can round-trip. The enhanced response sets `X-Setjoin-Manage-Forwarding: true` only for a primary-mailbox actor with an unrestricted live `mail.pipeline` assignment. OU and scope-set assignments grant no forwarding write capability. The ordinary list response retains its established shape. To create, the org-wide pipeline admin sends `POST /api/admin/rules?forwarding=1` with `address` and optional `keepOriginal` (default true). The server binds the signed primary mailbox. `PATCH /api/admin/rules/{id}` accepts `address`, `keepOriginal`, and the previously observed actions. A changed or unsupported program yields 409, and a rule outside the actor's nontransport primary mailbox yields 404. A mailboxless administrator receives 403 for this form. The existing native and template APIs retain their own semantics. The configuration writer shares the delivery address predicate, existing audited create/update reducers and receipt handling.

Read routes and dry-run use the worker credential after the org-wide gate.
Dry-run (`POST /admin/rules/{id}/test`) calls `rule_dry_run` (#267), evaluating
conditions against up to 20 recent messages from the last 7 days under a 5 s
`statement_timeout` (200 with matches; 404 when rule is missing).
On live authority-resolution failure frozen Go retained the verified JWT's signed
grants; owner-approved security fix 2026-11-05 (#484) drops them (`authority::lookup_failed`,
fail closed). Personal-rule and sweep caps (100 / 3) are enforced in the database:
exceed the caps (#484/#758): a mailbox-scoped locked write (`TxFactory::run_mailbox_locked_tx`) locks the mailbox row `FOR UPDATE`, counts and writes as separate statements of one transaction, and returns `RolledBack(Rejection::Body(CappedError::CapReached))` when full so no row or `rust_operation_receipts` entry is persisted. Tests: gateway `secfix3_rules`; mutants via `scripts/dev/test-secfix3-mutants.py`.

Both template tables (`rule_templates` and `rule_template_visibility`, with
expression unique index and `FORCE RLS` on `rule_template_visibility`) are part
of the active schema (`V304__rule_templates.sql`, #267) and all template SQL
contracts are verified in `SQL_CONTRACTS`.

Template reads and writes use the request credential after live console/pipeline
admission. Unlike rule administration, domain-scoped template admins are allowed.
List/get/resolve preserve raw jsonb key order and decode NULL descriptions as `""`
(#267). Resolve requires enabled=true.
Create is a single INSERT that honors explicit `enabled` (defaulting to true when
omitted, #267). Update is a single statement: absent description clears it, while
absent name/category/programs/optional enabled/sort retain their stored values;
system rows (`is_system=true`) may only update `enabled` and `sort_order` (#267).
These direct template writes emit no audit/state/notify.
Delete retains system-row refusal and FK-cascaded visibility deletion.
Visibility uses the nullable target user (NULL = global override): one upsert or
one null-safe delete, always 204 on an acknowledged success. Personal template
list filters both per-user and global (`user_id IS NULL`) hidden overrides (#267).
Template instantiation validates required and email parameters, binds declared
placeholders in complete JSON string values in one traversal, and rejects any
remaining placeholder. The gateway returns HTTP 400 for validation failures.
The authenticated primary mailbox must have a positive ID before the request
calls `rule_config_template_create` and writes its audit row. V320 repairs the
built-in programs and enforces the persisted personal and transport rule scopes.

The qualification corpus and recording workflow are documented in
[`tests/conformance/rules/README.md`](../../../tests/conformance/rules/README.md).
All 21 routes have ownership/invalid-input observations and status mutants;
mutators additionally cover repeated requests, every mailbox state counter and
row companions. Family audit/state/tenant mutants change real observed effects.
Before/after COMMIT cuts must return an operation ID and resolve its durable
receipt, with all effects respectively absent or identical to the Go recording.
No F09 handler emits a notification in Go; inventing one would violate parity.
Common admission still forwards unported security shapes owned by #349–#352;
there is no F09 back-to-Go flag or alternate native error fallback.
