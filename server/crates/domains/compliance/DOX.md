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

The [worker](../../worker-adapters/DOX.md#journal-delivery-1567) holds the
same exclusive claim while reading the latest record and delivery receipt.
The durable receipt key is
`(tenant_id, journal_mailbox_id, transport_id, report_sha256)`.
Even identical reports require separate receipts for distinct transports.

After checking the transport ID, the worker passes the other three fields
to `plan_replay` as a policy `DeliveryReceipt`. The policy validates the
report and returns `AlreadyDelivered` only when those fields match the
record. The redacted alert ID can repeat across transports. Never use it
to deduplicate deliveries.

Transient retry delays double from one minute to one hour, with ten total
attempts and a seven-day window from first failure. Terminal failures and
exhausted retries trigger a critical alert and immediate quarantine. The
deadline never authorizes deletion.

## Journal envelope guard

The [guard](src/journal_envelope_guard.rs) binds a rule-selected report to
its tenant, company, source mailbox and live routes. A deferred failure
requires a matching atomic commit receipt before primary acknowledgement.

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

## Recoverable Items hold and quota audit (#1568, #1003)

[`hold_quota_audit`](src/hold_quota_audit.rs) compares two complete server
snapshots against the authorized tenant, mailbox generation and version.
A scope mismatch returns `Forbidden` even when the other snapshot is missing.
Litigation Hold, matching In-Place Hold, WORM and Delete-Protected Version
each veto purge. Checked folder and reservation totals drive inclusive
warning, prohibit-send and prohibit-send-and-receive thresholds. Ties use
the strictest limit. Invalid evidence blocks purge.

The in-memory result records each protection change, newly reached threshold
and refused purge using fixed categories only. The caller rechecks authority
and evidence under lock and persists audit in the authorized scope. Eligibility
clears only this check. No live purge or hold mutation runs here.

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

## Mail retention review

[A17 Stage A](src/mail_retention_review.rs) (#983) runs in
`setjoin-compliance`. It compares observed mailbox state and the ordinary
recovery window with [retention and archive policies](src/retention_label_cascade.rs)
and holds. An empty client view or elapsed deadline cannot prove destruction.

Direct global administrators need a Mail console permission for review.
Export separately requires `mail.export` and a current grant for each record
in one mailbox, active case and completed search. The verifier
checks ordered versions, sizes and SHA-256 against an independently committed
[export audit](#export) and original inventory. Keep the
receipt with the case. Log only counts, byte totals and error codes. Missing
or conflicting integrity evidence leaves the result uncertain and originals
untouched. [Synthetic tests](src/mail_retention_review/tests.rs)
cover the in-memory checks. Live enforcement, receipt storage and isolated
Outlook Classic comparison remain unverified.

## eDiscovery verification

Use [the HTTP cases](../../../tests/conformance/compliance/CASES.md) and
`sql/tests/rust_compliance.pg`. Native `suite_chat` tests exercise all 12
routes, compare HTTP responses and database state, verify audit chains and
notifications, and check committed effects after interrupted COMMITs.

## External encryption and restricted evidence (Stage B)

[`interop_evidence_guard`](src/interop_evidence_guard.rs) requires a direct
tenant user and current server snapshots. Recheck at use and on every retry.

- U15 (#1060) admits only mandatory OME with current provider confirmation
  for the owner, message revision, final envelope and exact rights. Purview
  templates and unknown methods are unsupported. Missing, stale or mismatched
  confirmation is unavailable. Any refusal or encryption failure stops delivery.
- G02 (#1043) checks one SP-0 approval per actor, generation, action and
  evidence revision. Bind the context digest and current approval reference.
  Owners may record or withdraw. A separate actor may review. Self-approval,
  withdrawal and either exclusive expiry block access.

These checks enable no provider, pilot, content access or export.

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

### Case export scope (Stage B, #1153 and #1197)

[`case_export_scope_guard`](src/case_export_scope_guard.rs) requires the direct
case custodian, global `mail.export` permission and a current server grant for
the exact selection. Bind one tenant, active case, source owner and export
generation. Keep recordings, transcripts and compliance records in separate
ID order, with 1–500 artifacts total. Search, retention and hold coverage
alone confer no export rights.

Compare the recomputed SHA-256 with the immutable case pin. Recheck the grant
and pin under lock through delivery and on retry. The caller verifies content
bytes and commits the audit. This preflight changes no live routes or holds.

## Chat compliance (#291)

See [policy exposure and case holds](chat.DOX.md#policy-exposure-and-case-holds)
and [content and evidence](chat.DOX.md#content-and-evidence).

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
