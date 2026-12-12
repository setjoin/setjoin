# Compliance (F04, #289–#291)

`setjoin-compliance` depends only on foundation crates. Gateway adapters are
`crates/http-adapters/src/compliance.rs` (mail), `retention_audit.rs` (retention/audit)
and `chat_compliance.rs` (chat). Frozen Go is authoritative (ARCH-029/030).

## Slice ownership

All 39 F04 registrations have exactly one slice, checked through the public
inventory by `python3 server/tests/conformance/compliance/slice_map.py`:

- `ediscovery` (#289): 12 `/admin/ediscovery*` routes (case CRUD/close/associate,
  search start/read, litigation hold/release, case-bound MBOX/PST export).
- `retention-audit` (#290): 14 audit, retention and content-search routes.
- `chat-compliance` (#291): 13 `/admin/chat-*` routes.

All 39 F04 routes (12 eDiscovery, 14 retention/audit and 13 chat compliance)
are ON by default after HTTP/effect, mutant and commit-loss qualification. Slices append
modules to this crate and disjoint adapter registrations; never add family
crate dependencies.

## Authorization

eDiscovery is an organization-wide admin surface. Go rejects every domain-scoped
principal with an audited 403 before handler execution. Case reads use the Mail
console permission set, content reads/export use `mail.export`, writes use
`compliance.write`. The verified actor supplies ownership/audit identity. Message
operations explicitly use the worker credential, as frozen Go does, never a
request-selected credential or SET ROLE. Cases use the request credential.

## eDiscovery case reads

List and detail preserve Go struct field order, HTML escaping, RFC3339 seconds,
optional closed/description fields and search counts. NULL `description` values
are decoded as `Option<String>` and omitted from JSON (200, #218). Detail's
child-search query is best-effort. Case listing ignores query input.

## eDiscovery case writes and message holds

CreateCase, UpdateCase, DeleteCase and AssociateSearch are each Go's single
statement, with no audit/state/notify. Rust binds the verified actor in its
statement and uses the foundation receipt transaction. CloseCase calls
`rust_compliance_case_close`; hold/release call `rust_compliance_message_hold`
on the explicit worker credential. Both reducers commit data and audit atomically
and propagate UPDATE/audit failures (rolling back and returning 500, #218).
Unknown commit outcomes return 503 with `X-Operation-ID`, per the foundation rail.

Body decoding uses the gateway's Go-compatible first-value/field-occurrence
helpers: folded keys, trailing input ignored, string null as a no-op, pointer
null as a reset, null integer-slice elements as zero. Case edits may target a
closed case; search association may target a closed case.

## Search results

`GET /admin/ediscovery/{id}` uses `mail.export` and the worker pool. It renders
Go's search struct and its nullable results list; content comes only from the
persisted result binding of a case-bound completed search, capped at 500 rows.
Absent optional JSONB query keys default cleanly to empty strings (200, #218).
Stored mailbox IDs follow Go's float64-to-int64 conversion.

## Search jobs and KQL

SearchStart commits its one INSERT before launching a process-local, bounded
2-hour worker job. The request's routing decision chooses its writer; there is
no shared cron/singleton to disable through GO_WORKERS_OFF. Running/failed
transitions are individual statements with creator predicates. Completion calls
`rust_compliance_search_complete` (joining `mailboxes mb` so KQL `mailbox:`
predicates work, #218) for count, persisted result replacement and complete
status atomically. When `keywords` is empty, legacy search omits the FTS clause
so `fromAddr`-only searches match messages (#218). Terms use bound text-array
parameters; only allowlisted parser operators/columns enter SQL. Go's 4096-char,
32-depth, and 128-term limits remain. `kql::parse` rejects NUL (#436), trailing
`AND`/`OR` operators, and unterminated quoted strings with 400, and negated
`subject:`/`body:` emit valid `NOT (col @@ plainto_tsquery(...))` SQL (#218).

## Export

Export requires `mail.export`, an active case and completed persisted coverage
for every deduplicated positive numeric ID. `ids` must be valid UTF-8
comma-separated positive integers (1..=500); malformed, non-positive, or
non-UTF-8 `ids` return 400 `invalid ids`, and duplicate IDs are deduplicated
preserving order before custody headers, checksum, and audit (#218).
`rust_compliance_export_authorize` rejects empty IDs and commits its mandatory
audit before any custody or object byte; audit failure returns 500 with no
outbound object request. Organization-wide worker reads then stream message
metadata and signed S3 bytes through a bounded channel (using `blob_object` so
valid 200 OK blobs without `Last-Modified` export cleanly while 404/read errors
fail with 500 before headers flush or abort the stream after flush, #218).
Client disconnect cancels pending reads; HEAD drains object reads. PST remains
an audited 501.

## Oracle

`cargo test --locked -p setjoind --test suite_chat -- compliance_recorded:: --test-threads=1`
needs the disposable schema and documented owner/app/direct DSNs with
`REQUIRE_DB=1`. There are 167 immutable frozen-Go HTTP/effect cases across all
12 routes plus seven HEAD recordings, 12 route-status mutants, three family mutants (audit, state and domain
scope), eight before/after COMMIT wire faults, both kill switches and deferred
request forwarding. Every native replay has no Go upstream, uses bundled ON
entries, and asserts zero F04 proxy attempts. Recordings retain response bytes,
all headers, persisted rows, mailbox state, audit, notifications and signed S3
calls. No recorded notification exists, so no-notify is inapplicable.

SQL seam: `sql/tests/rust_compliance.pg` (28 checks); `V283__compliance_message_hold_refs.sql` ships the 5-arg `rust_compliance_message_hold(..., p_with_refs boolean)` overload for flat upgrades. WORM hold/release
calls S3 `PutObjectLegalHold` natively (`compliance.rs` + `S3Store::legal_hold_with_retries`)
when `WORM_MODE` is enabled and `WORM_LEGAL_HOLD_ENABLED` defaults on. Platform #301 and Blobs
#419 qualify F16 PutObjectRetention independently. Full corpus and recording instructions: `tests/conformance/compliance/CASES.md`.

## Chat compliance (#291)

`src/chat.rs` and gateway `src/chat_compliance.rs` own this slice without a
family dependency. The HTTP/effect oracle is
[chat-compliance/CASES.md](../../../tests/conformance/chat-compliance/CASES.md).
These are organization-wide consoles: view/manage grants admit metadata reads;
content access requires the separate `chat.ediscovery` permission. Resolve live
admin grants before the feature gate, preserving the audited middleware denial.
The slice's inventory is ON after the qualification below.
Per-channel F12 administration stays in the Chat crate.

Policy/case reads use the request pool; hold, preview and overview reads use the
explicit worker pool, matching Go's RLS authority. Hold browsing adds a separate
best-effort core audit. Preview calls the existing purge reducer with dry-run
true and never destroys content. JSON keeps Go struct/map order, HTML escaping,
raw JSONB order and timestamp shapes.

Policy create/update/delete call `rust_compliance_chat_policy` on the request
credential. The worker-owned DEFINER function performs Go's organization-wide
exposure read, fences the authenticated manage grant in each mutation, and
contains core audit failures in a savepoint. Preserve the seven-day re-arm and
`confirm=DESTROY`; updating a pending (`effective_at > now()`) policy includes
the target policy in its pre-update baseline so no-op updates keep
`moreDestructive = false` and do not restart its grace window (#220). No state
bump or notification is added. SQL seam: `sql/tests/rust_compliance_chat.pg`.
Grace cases preserve deadline change bits and remaining grace hours before
normalizing timestamps, so an omitted or unnecessary re-arm remains observable.

Case-bound holds call `rust_compliance_chat_command`, which invokes the canonical
set/release reducer with the authenticated manage-grant predicate and then attempts
Go's best-effort global audit. Mandatory channel-chain errors roll everything back.
Custodian placement checks `admin_can_reach`; channel placement remains org-wide.
Release keeps Go's empty-reason and closed-case allowances, repeat refusal, and
last-coverage audit rule. The 14 placement and 12 release HTTP/effect recordings
observe all hold/coverage rows and independently verify the chain before masking
its digests. SQL seam: `sql/tests/rust_compliance_chat_holds.pg`.

Chat search and channel read require the separate `chat.ediscovery` grant, never
manage alone. The oversight wrapper calls canonical `chat_ediscovery_search/read`
and best-effort core audit in one request-owned transaction on the explicit worker
credential. Persisted search/read actors come only from auth; DTOs build an
allowlisted query. Go's Han property comes from `setjoin_contracts::han`. Raw JSONB
field order and arbitrarily large numeric tokens survive response compaction.
Date validation uses shared `setjoin_contracts::go_time::parse_rfc3339` (`GoTime` preserving
±24:00..±24:60 UTC offsets across all callers, #220) while sending the
unchanged bound to PostgreSQL.
The matcher decodes resource segments and preserves Go StripPrefix's encoded-API
mount404. The HTTP corpus covers cursors/limits, nonmembers, SOD, decoded paths,
canonical/optional audit faults and the1001-digit stored-payload regression.

Chat ZIP export first commits the live `chat.ediscovery`-gated canonical
`chat_ediscovery_export_begin` and best-effort core audit through the oversight
reducer. `chat_export::Snapshot` then owns one worker-credential REPEATABLE READ
READ ONLY connection; counts, content and manifest provenance share that
snapshot. Row streams are bounded and cancellation drops the connection. ZIP
peripheral output starts only after a known committed command outcome; Unknown
returns the operation handle without object reads or success bytes.

Qualification is173 ordinary Go recordings plus13 per-route status mutants,
16 real COMMIT cuts with authenticated receipt resolution, both switches and
shared-auth deferral byte preservation. All13 chat inventory routes are ON;
the retention/audit slice (#290) is also ON in the integrated family.
ZIP records independently verify CRC/content SHA and committed chain pins;
normalization and HEAD alias coverage are specified in the corpus CASES.md.
SQL seams cover policy9 and oversight24 assertions, including content grant
revocation and zero actors. No worker ownership changes in this slice.

## Retention and audit (#290)

`retention.rs` and gateway `retention_audit.rs` own the second slice, including
`/admin/content-search/*`. Qualification lives in
`tests/conformance/retention-audit/CASES.md` and `tests/retention_audit_recorded.rs`.
Policy reads decode nullable `description` as `Option<String>` and omit empty
strings (#219). Creation and updates both accept `delete`, `archive`, and `hold`
(#219). A null patch field is ignored, including retainDays.
Verified live authority supplies the domain predicate; global admins may target
any domain, and domain admins see global policies but cannot mutate them.
The three `rust_compliance_retention_*` reducers commit Go's returning-row audit
and policy change together. Update locks the scoped pre-image; mutation repeats
the ownership predicate. Audit failure rolls the change back. Scoped creation
uses the authenticated domain, never the requested identity. No extra JMAP state,
journal or notification is added.

Log retention get/set/prune uses the Mail console, compliance.write, and
org-wide-only gates: domain-scoped principals are rejected with an audited 403
`console.denied` (#219). Missing, non-integer or non-positive settings read as
null. Setting replaces all four values, treating omitted/null/non-positive values
as zero. The four ordered upserts run in `rust_compliance_log_retention_set`;
table triggers publish four `config_changed` events in that transaction. Prune
calls `prune_log_tables` through `rust_compliance_log_prune`, preserving WORM
audit-table exclusion and propagating DB errors as 500 (#219).

### Global audit console

`audit.rs` owns list, CSV, chain verification and audit policy. Reads require
`audit.read`; CSV and policy writes require `audit.export`. Domain-scoped principals are refused by the central global-only permission
guard, with a distinct audited reason before handler execution. Policy PUT applies the live header reason
gate before decoding, always requires its body reason, records the verified actor,
and commits audit atomically in `rust_compliance_audit_policy_set` (#437).
Missing header denials commit their own best-effort sensitive-action audit.

List preserves Go struct order, omitted fields, raw JSON image key order and
nullable empty lists; invalid UTF-8 query encoding or malformed `user_id` return
400 (#219). CSV uses the foundation Go format, renders nullable `target_type` as
an empty string instead of truncating on scan error (#219), and preserves formula
escaping and multiline output. Chain verification calls the existing verifier
through a scoped read so trusted audit keys apply; the gateway parses optional
ID bounds exactly as Go does.

### Content search and purge

`content.rs` uses the explicit worker credential after compliance.write and an
org-wide-only gate. Legacy FTS/from/date/mailbox filters and the KQL compiler
support `fromAddr`-only searches (omitting FTS when keywords are empty), return
400 on invalid dates/query data and unclosed/trailing KQL, and emit valid negated
KQL SQL (#218, #219). Arguments remain bound text-array values, including
integer-exact mailbox IDs. The 64 KiB body cap, first JSON value, folded keys
and null slice elements match Go. A NUL-bearing KQL request is a local 400 (#436).

Purge calls `content_purge_messages` through the foundation receipt transaction.
Actor ID/email come from the verified token. It preserves held messages/mailboxes,
duplicate/missing counts, audit and rollback on any non-hold error, emits JMAP
`destroyed` journal rows, bumps `mailboxes.jmap_email_state`, and pushes
`tag:<mailbox>` `state_change` notifications (Wave 2.7 #554). Reason minimum
length counts Unicode characters (`chars().count() < 10`), not UTF-8 bytes (#219).
Case/ownership IDs supplied in the body never select actor authority.

### Retention/audit qualification

All 14 second-slice entries are bundled ON. Native replay requires those exact
bundled decisions and no Go upstream; every local case checks F04 proxy count zero.
The corpus is 150 immutable Go observations (149 catalog cases plus a redundant
empty-GET smoke case), with row projections derived only from those observations.
Qualification has 14 route status mutants, four database/authority effect mutants,
14 before/after COMMIT cuts, both 14-route kill switches and original-byte NUL
forwarding. No behavior divergence is accepted. SQL ownership/rollback seam:
`sql/tests/rust_retention_audit.pg` (20 checks).

Security (#437, owner-approved 2026-11-05): `rust_compliance_audit_policy_set` writes its audit row in the same transaction; an audit failure aborts the policy change (Go swallowed it). Mutant `sql:audit-policy-swallows-failure`.
