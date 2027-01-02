# JMAP methods and request validation

## Shared calendar occurrences

`CalendarEvent/setOccurrence` uses the personal account and verified actor
in the first two SQL positions. The [wrapper](../../../../sql/reducers/calendar_recurrence.sql)
passes the actor to the locked occurrence edit. Explicit writers can change
one public instance. They cannot book a room on the owner's behalf.
`CalendarEvent/freeBusy` preserves mailbox order and returns null intervals
for unknown targets. Both `freeBusy` and `queryFreeSlots` take mailbox IDs in
`userIds`. With unknown coverage `queryFreeSlots` yields no suggestions. This
does not restrict whom the organizer may invite.

## Contact cards

`ContactCard/set` runs the registered `jmap_contact_set_create`,
`jmap_contact_set_update` and `jmap_contact_set_destroy` reducers through the
mailbox-scoped batch handler. All three SQL contracts are verified on the live
schema. Actor review rejects missing reducers. Photo writes take the uploaded
SHA-256 string and ContactCard/get returns `avatar.blobId`. The download endpoint
requires a live personal contact and a verified upload by the same user.

## Mail command contracts

HTTP and WebSocket share the [Seen classifier](src/http/seen.rs) after
reference resolution. Owners and delegates with `read` or `full_access`
may use `Email/set` for one to 128 canonical message IDs when every patch
contains only a boolean `keywords.$seen` or `keywords/$seen`. A null path
value clears Seen. A null value inside the keywords object, a malformed
flag, another property or another mutation stays on the general write
path. A mixed method never applies just the Seen portion.

The [sealed capability](../../authz/DOX.md#wave-14-shared-groupresolver-sealed-principals-and-unified-policygate-542)
binds a single [reducer](../../../../sql/reducers/jmap_email_set_seen.sql).
After taking the mailbox lock shared with revocation, the reducer rechecks
the enabled actor, mailbox lifecycle and grant before comparing any
`ifInState` token exactly. It invokes `jmap_email_set_update` once for the
batch. Foreign messages return `notUpdated` with `notFound`. Each accepted
call writes one actor-scoped `email_set` audit row with `details.operation`,
including a no-op. Only actual changes advance state, journal and notify.
An unknown commit returns the operation ID in the error detail. Use
[`lookup_set_seen`](src/set_seen.rs) with the same actor, mailbox and live
read access. Test both transports, cancellation and a revoke holding the
lock in [jmap_batch_delegate](../../../bins/setjoind/tests/jmap_batch_delegate.rs).

`query_email_list` and general `Email/query` use `jmap_email_query` in a
read-only mailbox transaction. Preserve the JSON type of `inAllMail` through
classification. Its presence routes the query through the scoped reducer even
when the request includes an Inbox tag. The [V010 filter](../../../../sql/DOX.md#all-mail-v010)
applies archive, trash, spam and quarantine rules before computing total and
page IDs. The exact Inbox shortcut remains limited to its supported shape.

Pinned messages sort first. Within each group, break `receivedAt` ties by
message ID in the same sort direction across pages. `Email/query` reports
`canCalculateChanges` as false. The separate [query changes guard](src/jmap_query_changes_cap_guard.rs)
counts removals and additions against one limit and requires increasing
absolute insertion indexes. Oversized or misordered pages leave the cursor
unchanged.

`Email/changes` and the shared entity changes reducer return decimal ID
strings. Each ID consumes a slot on its first appearance. Page at whole
state boundaries before collapsing the selected changes. SQLSTATE
`BZ011` and `BZ006` map to `ChangesError`. Other failures map to `Other`.
These reads produce no audit row, state bump, journal entry or push.

`Email/get` calls `jmap_email_get` and writes an `email_get` audit row
with null details through `run_mailbox_audited_read_contract`. It creates no
receipt. [Decrypt-on-read](src/http/smime_decrypt.rs) runs afterwards for
`smime-encrypted` mail and audits `email_decrypt_read`.

HTTP and WebSocket dispatch general `Email/set` through `execute_locked`
with owner or `full_access` authority. Compare a non-null `ifInState` exactly
under the mailbox lock before any write. A mismatch returns `stateMismatch`
without an audit, state bump, journal entry or scheduled action.
Snooze, create, ordinary update and destroy share one transaction and one
`email_set` audit row. Return the original state and the final phase's
state, including successful snoozes. The worker checks
`owned_blob_set` against `blob_uploaded_by` for both first and deduplicated
uploads or readable message attachments on an owned mailbox or the verified source account.
Limit snoozes to 128 per call before taking locks. Each
`jmap_email_set_snooze` call isolates `message_snooze` in a PostgreSQL
exception block. Missing messages and past dates become `notUpdated` entries.
A missing system tag or unexpected database failure aborts the batch.
Map deterministic reducer errors through `failure::classify`.

For ordinary updates the [handler](src/http/set.rs) excludes keys outside
PostgreSQL `bigint` syntax or range before the reducer sorts IDs. After the
state check, each rejected key gets `invalidArguments` in `notUpdated` under
its original spelling. Valid siblings proceed. Malformed dates still fail
the method. A call with only these rejected updates returns an empty `updated`
object and equal states. It writes one audit row without a journal entry or push.

Archive an Inbox message by setting `mailboxIds/<Inbox ID>` to null. A
surviving label can become primary. Undo sets the same path to true,
restoring Inbox as the primary IMAP folder while keeping intervening label
edits. [Repeating either patch](../../../../sql/tests/jmap_email_noop_update.pg)
on unchanged membership still returns the ID in `updated`. It preserves IMAP
UIDs and state and emits no journal entry or push. If a whole-map Archive
left no primary, a repeated removal leaves that label arrangement intact.

`Email/recover` and `Email/purge` each use one reducer statement with the
matching mailbox audit and `details.operation`. Use `read_paged` for
`Email/deletedQuery`, `Email/bundles` and `Email/nudges`.
`Email/nudgeDismiss` preserves unrelated view preferences and appends
a thread ID at most once.

The retired `feature.rust_mark_read` and `feature.rust_inbox_list` switches
do not affect mail commands. The host admits once through the shared policy
gate. For a foreign mailbox, [family account resolution](src/http/account.rs)
returns `accountNotFound` without a live grant, even during suspension.
After the grant passes the method gate, capability minting rechecks it
before reporting suspended or detached access as `forbidden`.
[Database tests](../../../bins/setjoind/tests/jmap_db.rs) check both
switch settings, encrypted mail without a key and the 429 response from
`EdgeLimit::for_front_door`.

## Core and Blob metadata (#316)

`Core/echo` reflects any JSON argument, including null or a foreign account
ID, without touching user data. `Blob/get`, `Blob/copy` and `Blob/lookup`
use the explicit worker pool in `JmapServices`. The attachment join in
`OwnedBlobs` binds the verified actor across owned mailboxes. Echoed
account strings confer no authority. `Blob/copy` writes nothing.
Empty error details are omitted by the JMAP problem encoder.

## Message REST routes (#469, JMAP1B)

[Message commands](src/messages.rs) cover focus, download,
`attachments.zip` and unsubscribe under `/api/messages/{id}`.
Resolve the owning mailbox on the worker using the verified user.
`jmap/message.focus` binds the message and received timestamp in the
same statement as `set_message_focus`. `jmap/message.unsubscribe` writes
the core-tier audit and sender-list block atomically. Report failed writes
with 500. The ZIP writer renames dot entries to `attachment`, refuses
more than 200 attachments with 413 and stops at 1 GiB.

## Wave 1.8c cutover (#546c)

Keep typed `SqlContract` entries in [src/sql.rs](src/sql.rs).
Use `TxFactory` with the required mailbox capability. `EMAIL_GET` uses `SqlScope::MailboxAuditedRead`
through `run_mailbox_audited_read_contract`. Unsubscribe uses
`rust_jmap_unsubscribe_record` bound to the current user. Submission
prelocks the user, then the mailbox, before locking draft messages.

## Wave 3A JMAP SQL & Seam fixes (#22, #255, #263, #252, #261)

* `jmap_email_set_update` accepts keyword and mailbox patch paths,
  rejects conflicts with `invalidPatch` and returns an ID-keyed `updated`
  object.
* `Email/get`, `Mailbox/get`, `EmailSubmission/get` and the family ID
  parser distinguish omitted or null IDs from an empty list.
* [Registration metadata](../../../bins/setjoind/data/jmap_methods.tsv)
  binds method, capability, app and delegation gate. The
  [family fixture](tests/family_methods.tsv) independently checks scope,
  mutation and state preconditions. Test dispatch from the HTTP module
  to keep family files within their declared dependencies.
* [Integration tests](../../../tests/conformance/jmap/README.md) compare
  full responses and committed rows after each setup, action and repeat.
  Keep generated IDs linked to their fixture owner, verify the journal
  and audit rows, and observe actual notifications.

## Request and response text (#760)

Validate the full UTF-8 JSON document, including raw arguments and extension
values. Match declared keys exactly. Reject repeated keys and malformed
escapes. Undeclared method extensions cannot override a declared field.
RFC 8620 §3.6.1 distinguishes `notJSON` for invalid I-JSON from
`notRequest` for a valid document with invalid envelope or tuple types.
Report each WebSocket request error as a `RequestError`. Preserve the
outer request ID even if a malformed tuple precedes it or the ID is an
empty string. Omit `requestId` when no ID was supplied (RFC 8887 §§4.3.3–4).
The REST focus mutation requires a `focused` boolean. Email submission
rejects ambiguous signing or encryption intent as `invalidProperties`.
[Persisted request digests](../../contracts/DOX.md#uuid-identifiers-760)
remain stable independently of ordinary HTTP JSON escaping.

Family and submission type errors identify the public argument path and
expected JSON type. For `ids[0]`, report the expected element type.
