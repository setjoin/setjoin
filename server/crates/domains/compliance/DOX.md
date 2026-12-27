# Compliance (F04, #289–#291)

`setjoin-compliance` depends only on foundation crates. Gateway adapters are
`crates/http-adapters/src/compliance.rs` (mail), `retention_audit.rs` (retention/audit)
and `chat_compliance.rs` (chat). See ARCH-041 for HTTP contracts.

## Slice ownership

The `suite_chat` test `compliance_routes::every_f04_route_has_exactly_one_owner`
checks all 39 registrations against the compiled edge catalog and the route
tables used by the live HTTP fixtures.

- `ediscovery` (#289) covers 12 `/admin/ediscovery*` routes (case CRUD/close/associate,
  search start/read, litigation hold/release, case-bound MBOX/PST export).
- `retention-audit` (#290) covers 14 audit, retention and content-search routes.
- `chat-compliance` (#291) covers 13 `/admin/chat-*` routes.

Each slice registers its own adapters and domain modules. Keep domain
dependencies within the foundation layer.

## Journal delivery failures

[Stage A](src/journal_delivery_policy.rs) (#1567, EX13-19, #1548) plans
failures for a rule-selected, verified `journal_wrap_policy::Report`. It
performs no I/O. Missing or unverified routes block primary delivery.
`FailClosedReject` also blocks primary delivery on any journal failure.
The default `DeadLetterWithAlert` requires a durable report, immutable record
and redacted operator alert together before acknowledging primary delivery.
Never redirect failures to the sender.

Initial failure and replay both enforce the wrapper's bare ASCII dot-atom
and DNS-domain checks. Neither the journal nor the alternate failure route
may match the sender, on-behalf-of address, any recipient (including Bcc)
or any expanded member. Compare whole addresses case-insensitively.

Under the same exclusive queue claim, read the latest record and the durable
delivery receipt keyed by `(tenant_id, journal_mailbox_id, report_sha256)`.
Pass `Option<DeliveryReceipt>` to `plan_replay`. After validating the report,
it returns `AlreadyDelivered` only when all three fields match the record.
Identical report bytes sent to different mailboxes require separate receipts.

Transient retry delays double from one minute to one hour, with ten total
attempts and a seven-day window from first failure. Terminal failures and
exhausted retries trigger a critical alert and immediate quarantine. The
deadline never authorizes deletion.

## Authorization

eDiscovery is organization-wide. A domain-scoped principal receives an audited
403 before handler execution. Case reads use the Mail console permission set,
content reads and exports require `mail.export` and writes require
`compliance.write`. The verified actor supplies ownership and audit identity.
Message operations use the worker credential. Cases use the request credential.

## eDiscovery cases and message holds

List and detail return RFC3339 seconds, optional description and closure fields,
and search counts. A NULL description is omitted (#218). Listing ignores query
parameters. Each write reads one complete UTF-8 JSON object within 1 MiB. Use
exact field names. Duplicate, unknown and malformed fields, invalid list
entries and trailing input fail before mutation. The server supplies `createdBy`.

Create, update, delete and search association bind the verified actor.
They add no operation receipt, audit, state or notification changes.
Closed cases may be edited and searches may be associated with them. Closing
uses `rust_compliance_case_close`. Holds and releases call the invoker function
`rust_compliance_message_hold` through the worker pool. Both reducers commit the audit and change
together. Update or audit failure rolls back with 500 (#218). An unknown
outcome returns 503 without an operation ID.

The [V004 migration](../../../../sql/dbschema/V004__retire_legacy_compliance_hold.sql) leaves only the five-argument signature.
The caller requests message IDs and receipt times for partition-aware WORM lookups.
With `WORM_MODE` enabled, `WORM_LEGAL_HOLD_ENABLED` defaults on. The adapter
calls `S3Store::legal_hold_with_retries` for `PutObjectLegalHold`. With uploads
disabled, the response still counts distinct attachment objects. F16 also
covers `PutObjectRetention` (#301 and #419).

## Search results and jobs

`GET /admin/ediscovery/{id}` uses `mail.export`. Results are nullable and
come from at most 500 persisted bindings for a completed, case-bound search.
Missing optional query fields default to empty strings (#218). The reader and
the asynchronous filter both decode stored mailbox IDs directly as signed
64-bit integers. Values above 2^53 and through `i64::MAX` retain every digit.
An invalid list, non-integral ID or out-of-range ID fails decoding. A stored
query that fails decoding returns 500 and cannot yield a partial page.

Search start stores its query before returning 202. The bounded process-local
worker has a two-hour deadline. Running and failed transitions use creator
predicates. `rust_compliance_search_complete` joins `mailboxes` for `mailbox:`
and commits the count, replacement results and completion status atomically.
A `fromAddr`-only search omits the full-text clause (#218).

KQL allows 4,096 characters, 32 nested levels and 128 terms. Values are bound
text-array parameters. Only fixed columns and operators enter SQL. A NUL
(#436), trailing operator or unclosed quote returns 400. Unexpected input
reports its character position. A missing field value names the field.
Negated `subject:` and `body:` predicates use `NOT (col @@ plainto_tsquery(...))`
(#218).

## Export

Export requires `mail.export`, an active case and completed search coverage
for every positive numeric ID. Accept 1–500 comma-separated values. Reject
malformed URL text, non-numeric and non-positive IDs with 400. Deduplicate
IDs in encounter order before forming the custody header, checksum and audit
(#218). `rust_compliance_export_authorize` commits the mandatory audit before
any object read. An audit failure returns 500. PST returns an audited 501.

The bounded MBOX stream includes message metadata and signed S3 bytes. A 200
object without `Last-Modified` remains valid. A missing blob or read error
returns 500 before header flush, or aborts a flushed stream (#218). A client
disconnect cancels outstanding work. HEAD drains object reads.

## Policy archive and controlled export

[U04 Stage A (#1017)](src/archive_retention_export_guard/policy.rs)
extends the [compliance manifest guard](src/archive_retention_export_guard.rs).
Supply a current grant and a complete, ordered mailbox snapshot. Preview the
half-open time range, held and deferred messages, selected bytes and projected
usage. Confirmation requires a matching fresh preview within capacity.

Administrators with global `compliance.write` can plan server copies of due,
unheld mail. Members need an exact server-resolved `mail.export` grant.
Independent `audit.export` verification checks the pinned manifest and complete
MIME bytes, including attachments, against the reviewed selection. No deletion,
PST transfer or live I/O. Outlook Classic comparison remains pending.

## eDiscovery verification

Use [the HTTP cases](../../../tests/conformance/compliance/CASES.md) and
`sql/tests/rust_compliance.pg`. Native `suite_chat` tests exercise all 12
routes, compare HTTP responses and database state, verify audit chains and
notifications, and check committed effects after interrupted COMMITs.

## Collaboration retention and case holds (G21 Stage A, #1153)

[`collab_case_hold`](src/collab_case_hold.rs) evaluates a complete in-memory
snapshot for one authenticated tenant. Policies and holds can cover a tenant,
channel, meeting, artifact kind or individual item. Messages, attachments,
recordings and transcripts inherit coverage from their source. Any active
matching hold blocks purge. Release requires the assigned custodian and a
current server grant for that tenant, case and hold. Other holds remain active.

Only `EligibleForPurge` clears this check. It requires a matching finite policy,
expiry of the longest window and no indefinite retention. Deadlines are exclusive
and measured in 24-hour days from creation. Errors and missing policy coverage
block purge. The caller verifies grants and rechecks the snapshot at commit.
Stage A grants no content access and changes no live routes or workers.

## Chat compliance (#291)

`src/chat.rs` and `crates/http-adapters/src/chat_compliance.rs` own the
[13 organization-wide console routes](../../../tests/conformance/chat-compliance/CASES.md).
Resolve live admin grants before checking the feature toggle. Metadata reads
admit view or manage grants. Content access requires the separate
`chat.ediscovery` permission. The middleware audits denied access.
Per-channel F12 administration stays with [Chat](../chat/DOX.md).

Policy and case reads use the request pool. Hold, preview and overview reads
use the explicit worker pool. Listing holds adds a separate best-effort
core audit. Preview calls the existing purge reducer with dry-run enabled
and preserves all content. JSON commands require one complete UTF-8 object
within 1 MiB. Use exact field names. Duplicate or unknown keys, null list
elements, invalid scalar types and trailing input fail before mutation.

### Policy exposure and case holds

Create, update and delete call `rust_compliance_chat_policy` with the request
credential. The worker-owned definer function reads organization-wide
exposure, checks the authenticated manage grant in each mutation and isolates
core audit failures in a savepoint. The client consumes the typed 409 JSON
object with `code: "exposure"` and `exposedChannels`. An explicit
`confirm=DESTROY` permits the protected action. A more destructive change
re-arms a seven-day grace window. The pre-update baseline includes the
target when its `effective_at` is still pending. Repeating an unchanged
update preserves the deadline and returns `moreDestructive=false` (#220).
The policy mutation emits no mailbox state bump or notification.
See `sql/tests/rust_compliance_chat.pg`.

Case-bound holds use `rust_compliance_chat_command`. The authenticated manage
grant gates the canonical set or release reducer. A mandatory channel-chain
error rolls back the change. The global audit is best effort.
Custodian placement checks `admin_can_reach`. A global grant can create a
hold with no current channel coverage, including the zero-custodian fixture.
Channel placement is organization-wide. Release permits an empty reason and
a closed case, refuses a repeated release and audits the end of coverage
when the last applicable hold ends. See `sql/tests/rust_compliance_chat_holds.pg`.

### Content and evidence

Chat search and channel reads require `chat.ediscovery`. The oversight command
calls the canonical search or read reducer and attempts a core audit in one
request-owned transaction on the explicit worker credential. Auth supplies the
actor. The typed command selects the query fields. Han search uses
`setjoin_contracts::han`. JSON compaction preserves large numeric tokens,
including the 1,001-digit stored payload in the HTTP tests. Time bounds must
pass `setjoin_contracts::rfc3339` before the adapter sends them to PostgreSQL.
A malformed offset such as `+24:00` is invalid. Use a literal API mount.

ZIP export commits `chat_ediscovery_export_begin` through the oversight reducer
with a live content grant and best-effort core audit. Only a known commit can
start the download. One worker-owned, read-only repeatable-read snapshot binds
counts, JSON Lines, attachment references, provenance and manifest chain pins.
Federation coverage follows V140. An empty array means no known gaps. Each
entry needs a valid `parkedAt` and a reason of `backpressure`, `removed` or
`revoked`. An open gap omits `resumedAt`. Reject malformed histories before
completing the manifest.
The HTTP adapter waits for the ZIP writer and snapshot close as well as EOF.
An error in any of them fails the transfer.

Both ZIP and MBOX buffer the first 2 KiB. A producer error before the headers
returns a 500 problem response. After the first flush it terminates the HTTP
body with a transport error. Cancellation drops pending work. HEAD drains
the same producer and advertises a length only for small complete outputs.
The tests independently open ZIP archives, verify CRCs, member order, message
and attachment hashes, and compare the manifest with the committed chains.

## Retention and audit (#290)

`src/retention.rs`, `src/audit.rs`, `src/content.rs` and the
`retention_audit.rs` HTTP adapter own the
[14 retention, audit and content routes](../../../tests/conformance/retention-audit/CASES.md).
Policy and configuration commands accept a complete, exact-key JSON object
within 1 MiB. Content search and purge have a 64 KiB limit. Reject unknown
or duplicate fields, invalid list elements and extra documents.

### Retention policies and logs

Retention reads omit empty or null descriptions. Creation and updates accept
`delete`, `archive` and `hold` (#219). A null patch field leaves the stored
value unchanged, including `retainDays`. Global admins may target any domain.
Domain admins can read global policies and can change only their own.
Scoped creation takes its domain from authenticated authority.
The three `rust_compliance_retention_*` reducers commit the returning-row audit
and policy change together. Update locks the scoped pre-image and repeats the
ownership predicate. Audit failure rolls back the change. These writes add
no JMAP state change, journal entry or notification.

Log retention get, set and prune require the Mail console, `compliance.write`
and global authority. A domain-scoped principal receives an audited 403
`console.denied` (#219). Absent, non-integer or nonpositive settings read as
null. A database query or column decoding failure fails the complete read.
Setting replaces all four values. Omitted, null and nonpositive values become
zero. The ordered upserts in `rust_compliance_log_retention_set` publish four
`config_changed` events in that transaction. Prune calls `prune_log_tables`
through `rust_compliance_log_prune`, honors the WORM audit-table exclusion and
reports database errors as 500.

### Global audit console

Reads require `audit.read`. CSV and policy writes require `audit.export`.
The global permission guard rejects domain-scoped principals with an audited
reason before handler execution. Policy PUT checks the live reason-header
requirement before decoding and always requires its body reason. Failure to
read or decode the reason policy returns 500. A missing required header
produces a separate best-effort sensitive-action audit.
`rust_compliance_audit_policy_set` records the verified actor and commits the
policy change and audit atomically. Audit failure aborts the change (#437).

List preserves optional response fields and nullable empty lists. Invalid
UTF-8 query encoding or malformed `user_id` returns 400 (#219). CSV uses the
foundation formatter, renders null `target_type` as an empty string and
preserves formula escaping and multiline output. Chain verification uses
the existing verifier through a scoped read with trusted audit keys.

### Content search and purge

`src/content.rs` uses the explicit worker credential after global
`compliance.write` admission. The full-text, sender, date, mailbox and KQL
filters accept sender-only searches without a text clause. Invalid dates,
NUL input, unclosed quotes and trailing operators return 400 (#218, #219,
#436). Bound text-array values preserve exact signed mailbox IDs.

Purge calls `content_purge_messages` in one scoped transaction.
The verified token supplies actor ID and email. The reason requires at least
ten Unicode characters. Purge checks per-message hold state, which includes
holds stamped at delivery. Changing only a mailbox flag later does not
retroactively stamp existing messages. The reducer accounts for duplicate,
missing and held IDs and rolls back on non-hold errors. Successful deletion
adds `destroyed` journal rows, advances `mailboxes.jmap_email_state` and sends
`tag:<mailbox>` state changes (#554). See `sql/tests/rust_retention_audit.pg`.

## Verification

Run `suite_chat` against disposable PostgreSQL databases. The `ediscovery`,
`retention_audit` and `chat_compliance` modules check complete replies, scoped
state, actor-bound audits, notifications, absence of operation receipts and
local object requests. For lost COMMIT acknowledgements, compare the durable
state under the same principal and send a distinct operation over a fresh
connection. Never replay an uncertain write.
