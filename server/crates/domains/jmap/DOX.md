# setjoin-jmap — DOX (#214)

The [server contract](../../../AGENTS.md) applies.

## HTTP, push and synchronization (#685)

[HTTP](src/http/mod.rs) owns command classification, argument decoding,
ordered batch execution, created IDs, result references and wire errors.
Both HTTP and WebSocket requests require a nonempty `using` array and an
explicit `methodCalls` array. A missing, null or misnamed call list yields
`notRequest`. An empty list runs no methods. Each capability, method name
and call ID must be a string. Check every entry in `using` against the
[session capabilities](src/http/discovery.rs), including unused entries
and requests with no calls. An unsupported entry yields `unknownCapability`.
Preserve raw method arguments and ignore unknown extension properties
after validating the complete JSON document.

The [core capability](src/http/discovery.rs) advertises `maxSizeRequest`
(10,000,000 bytes), `maxCallsInRequest` (32) and Setjoin's local
`maxSizeMethodArguments` (2,000,000 bytes per raw argument value).
Both transports enforce the same limits. Check each call's size and
declared capability in request order before any method can commit.
An exceeded limit rejects the entire request with
`urn:ietf:params:jmap:error:limit` and a `limit` property naming it.
An unregistered method has no required capability. Its `unknownMethod`
error and other method errors, such as invalid result references, stay
in the ordered response and preserve earlier successful changes.

HTTP and WebSocket check the verified actor's `mail` entitlement on each
mail, submission, vendor mail and message-attachment Blob call (#1527).
Guests, denial and lookup failure yield a per-call `forbidden` before
reference or account resolution. Other calls retain their own gates,
including source-specific checks for reminders.

Request identity comes from verified admission. The domain compares
an account ID with the admitted mailbox or resolves a delegated grant.
The [host session check](../../../bins/setjoind/DOX.md#library-preflight-helpers)
runs before member HTTP handlers consume a body, at WebSocket upgrade and
again for each JMAP Request frame. Both transports reject an entire
impersonated batch before dispatch if any call differs from `Email/query`
or `Core/echo`. Uploads reject impersonation even without the host hook.
`JmapScope` carries actor, mailbox and generation for operation envelopes.
Callers can derive this metadata from a verified mailbox owner with
`JmapScope::from_owner`. `JmapScope::from_principal` copies those fields from
a resolved mailbox. Raw ID constructors stay crate-private.
Queries still need a matching principal or capability.

The [injected services](src/ports.rs) connect the host's front door, object
store, search facade and Calendar egress to the handlers. The host translates
an existing PolicyGate admission, applies the session denylist and binds
the dedicated worker credential to domain-selected statements. Only the
domain can construct a bound statement. It controls submission prelocks,
receipt recording, commit classification and rollback. The host keeps
database pools and private credential material out of the domain API.
Calendar builds invitations, checks the verified sender before storage,
retries storage and enqueues using the request credential. JMAP checks
the method and bounds egress to 100 messages per call.

The [sync hub](src/sync_hub.rs) shares the host LISTEN dispatcher with
WebSocket and EventSource. Keep the same connection registry, connection
limit, policy gate, and explicit or lazily initialized sync hub for both
transports. The closed `SyncRead` operations distinguish user-scoped guest
and membership reads from cross-tenant invalidation and revocation reads.
Recheck current access before detaching a scope. A surviving calendar
grant limits the mailbox data types. Pending Agent Access requests wake
only the primary mailbox owner. Saturating the priority control queue
forces a restart. Ordinary wakeups coalesce separately.

### Notes controls and downloads (E04, V018)

[Notes delivery](src/sync_hub/notes.rs) shares this hub and its lazy listener
with Notes HTTP downloads. Only revocation frames accept `notes`. Attach,
detach and ordinary wakeup scopes remain mailbox, space and channel.
Non-guest registrations take a worker snapshot before processing traffic.
The connection ID fences asynchronous results. The user's membership
versions take precedence over journal order for known grants, including
role changes that retain access. A new membership uses a different scope.
Reconcile current authority and the targeted journal on resync. A crossed
pruning floor, missing interval or unavailable snapshot forces restart.

Downloads register by user and observed membership version independently
of WS/SSE. Hold the registration through the final body poll and recheck
authority after registering. Cancel older matching transfers on committed
controls and cancel outstanding transfers on listener loss or shutdown.
The registry admits up to 2,048 concurrent transfers. Exercise the hub
unit tests and the [live sync suite](../../../bins/setjoind/tests/sync_wakeup_hub.rs)
for replay, guest exclusion and independent HTTP cancellation.

The table ownership manifest records read-only use of chat channel
membership for guest presence, sender and recipient S/MIME certificates,
and the revocation registries. Private key reads always filter by the
verified actor. Directory lookups by recipient email return public
certificates. The S/MIME operation binds the mailbox and actor to the
credentialed read. The [HTTP wire](../../http-wire/DOX.md) artifact producer
shares bounded download framing with compliance exports.

Run the `setjoin-jmap` lane and the host's JMAP, sync wakeup, WebSocket
and EventSource suites. Keep the family database tests in the database
and coverage wrappers under `http::family::seam`. Use the conformance
harness for disposable fixtures. The [domain tests](tests/domain_seams.rs)
cover scope narrowing, batch correlation and actor-bound blob projection.

## Task reminders

Task and follow-up timestamps require RFC 3339 offsets. The personal reminder
methods resolve source grants through the [family seam](src/http/family/seam/mod.rs)
and bind the permitted sources as a text array. Mail, calendar and tasks each
allow Reminder wakeups on the owner’s primary mailbox. Delegates, guests
and calendar-only viewers never receive another owner’s Reminder wakeups. The [reducers](../../../../sql/DOX.md#mail-tasks-and-reminders-v020)
filter before pagination and map disallowed single IDs to BZ038 (notFound).
Task/get and TaskList/tasks include both live message fields only for the
mailbox owner. Verify with the mounted 373 and 377 suites.

## Shared calendar occurrences

`CalendarEvent/setOccurrence` uses the personal account and verified actor
in the first two SQL positions. The [wrapper](../../../../sql/reducers/calendar_recurrence.sql)
passes the actor to the locked occurrence edit. Explicit writers can change
one public instance. They cannot book a room on the owner's behalf.
`CalendarEvent/freeBusy` preserves mailbox order and returns null intervals
for unknown targets. Both `freeBusy` and `queryFreeSlots` take mailbox IDs in
`userIds`. With unknown coverage `queryFreeSlots` yields no suggestions. This
does not restrict whom the organizer may invite.

## Personal calendar availability

`CalendarEvent/queryAvailability` uses `urn:ietf:params:jmap:calendars` over
HTTP and WebSocket. The Calendar app and `Gate::Personal` require the
organizer’s verified primary `accountId`. The [handler](src/http/family/calendar_event.rs)
calls the [catalogued read](src/sql.rs) through `family::seam`. The app
connection supplies the mailbox and verified actor. Delegated mail access
cannot substitute for either. The method has no mutation or state flag.

Supply `personIds` in attendee order. Each of at most 32 additional positions
is a distinct positive decimal user ID string in signed bigint range or a
JSON null for an unresolved attendee. Empty means self only. Fold a verified
self alias into the organizer before sending. An explicit self ID is invalid.
Keep the mailbox-ID contract of `CalendarEvent/queryFreeSlots` separate.

Supply one to seven ordered, non-overlapping `windows` with `start` and `end`
RFC 3339 instants at whole minutes with explicit offsets. Each interval has
positive length up to 26 elapsed hours. The first start through the last
end spans at most eight elapsed days. Use `durationMinutes` of 15, 30, 45,
60 or 90 and an IANA `timeZone` for ranking.

The response echoes `accountId` and `durationMinutes`. Its `windows` are the
checked prefix. Each includes `start`, `end` and ordered `people`. Index zero
is the organizer and additional indices preserve the input positions.
A `known` row has `index`, `state` and a complete `busy` list for that window.
An `unknown` row has only `index` and `state`. Keep verified rows visible
when another participant is unknown. Never infer that person is free.
The [projection](../../../../sql/DOX.md#verified-calendar-availability)
returns up to 20 `slots` with zero-based `windowIndex`, `start`, `end`,
`score`, `contiguousFreeMinutes` and `conflictCount` equal to zero.

Check the entire response before publishing. Invalid input returns
`invalidArguments`. Preserve account and entitlement refusals, including
the existing app-denial audit. Unexpected database, transaction or result
failures return `serverFail`. Never substitute the older mailbox query.
The [mounted cases](../../../bins/setjoind/tests/jmap_family_369.rs) use a
restricted app connection and inspect both transports, journal, booking,
outbound and notification effects. Run the family registration, binding and
receipt checks in `setjoin-jmap`. This source contract alone does not
establish installed schema support, client enablement or release approval.


## Contact cards

`ContactCard/set` runs the registered `jmap_contact_set_create`,
`jmap_contact_set_update` and `jmap_contact_set_destroy` reducers through the
mailbox-scoped batch handler. All three SQL contracts are verified on the live
schema. Actor review rejects missing reducers. Photo writes take the uploaded
SHA-256 string and ContactCard/get returns `avatar.blobId`. The download endpoint
requires a live personal contact and a verified upload by the same user.

## Mail command contracts

For `Email/set`, `set_message_seen` uses the `MARK_SEEN` statement in
[src/set_seen.rs](src/set_seen.rs). Its scoped transaction calls
`jmap_email_set_update` and writes the actor's `email_set` audit row in one
statement. A per-item reducer error can commit with a `notUpdated`
entry. A repeated read writes only the audit row. An unknown commit returns
the operation ID in `details.operation`. Use `lookup_set_seen` with the
same actor and mailbox to resolve it.

`query_email_list` and general `Email/query` use `jmap_email_query` in a
read-only mailbox transaction. Preserve the JSON type of `inAllMail` through
classification. Its presence routes the query through the scoped reducer even
when the request includes an Inbox tag. The [V010 filter](../../../../sql/DOX.md#all-mail-v010)
applies archive, trash, spam and quarantine rules before computing total and
page IDs. The exact Inbox shortcut remains limited to its supported shape.

`Email/changes` uses
`jmap_email_changes` for journal collapse and the change limit. SQLSTATE
`BZ011` and `BZ006` map to `ChangesError`. Other failures map to `Other`.
These reads produce no audit row, state bump, journal entry or push.

`Email/get` calls `jmap_email_get` and writes an `email_get` audit row
with null details through `run_mailbox_audited_read_contract`. It creates no
receipt. [Decrypt-on-read](src/http/smime_decrypt.rs) runs afterwards for
`smime-encrypted` mail and audits `email_decrypt_read`.

A single update or destroy uses `run_mailbox_write_contract_pipelined`.
`email_set_batch` executes create, ordinary update and destroy in order in
`run_mailbox_locked_tx` with one `email_set` audit row. The worker checks
`owned_blob_set` against `blob_uploaded_by` for both first and deduplicated
uploads or readable message attachments on an owned mailbox or the verified source account. Each snooze calls
`message_snooze`. Map deterministic reducer errors through `failure::classify`.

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

## Mailbox methods (#316, JMAP2)

`mailbox::read` runs get, query, changes and queryChanges reducers under the
authenticated mailbox. Malformed IDs appear in `notFound`. Requested
properties always include `id`. The owner's `myRights.maySubmit` is true.
HTTP/1.1 responses larger than 2 KiB use chunked framing.

`mailbox_set::set` calls `jmap_mailbox_set_batch` once. The wrapper owns
the atomic phase order and merges results from the effect-owning reducers.
The transaction adds no operation receipt or extra
mailbox audit. Only the verified context determines actor and database scope.

`Thread/get`, `Thread/changes` and `SearchSnippet/get` use the same scoped
read adapter. Omitted thread IDs select all non-deleted threads. Validate
state tokens first. Expose only the permitted validation message on
`BZ040`. Foreign threads and messages appear in `notFound`.

## Core and Blob metadata (#316)

`Core/echo` reflects any JSON argument, including null or a foreign account
ID, without touching user data. `Blob/get`, `Blob/copy` and `Blob/lookup`
use the explicit worker pool in `JmapServices`. The attachment join in
`OwnedBlobs` binds the verified actor across owned mailboxes. Echoed
account strings confer no authority. `Blob/copy` writes nothing.
Empty error details are omitted by the JMAP problem encoder.

## Discovery and HTTP peripherals (#316)

Session discovery reads capabilities, configuration and the actor's
delegations. A mailbox with only `full_access` stays listed with
`delegateGrants` and `isReadOnly: false`. Advertising delegated submission
and `inlineDelegatedSubmission` requires `send_as` or `send_on_behalf`.
Only `send_as` populates `sendAsAliases`.

Native device registration uses `jmap_session_device_register`.
Tests check the device timestamp
and the effective offline policy returned for a registered device.
An unresolved commit returns 503 without a lookup ID.

### Deleted items discovery

The authenticated member document at `/.well-known/jmap` reports
`purgeConfig.deletedPurgeDays` for the verified primary mailbox. Use the
[same resolver](../../../../sql/reducers/effective_deleted_purge_days.sql)
as the worker. Publish zero as a number when scheduled purging is off.
Omit only this field on an unknown setting, failed read or undecodable
result. Read `spamPurgeDays` independently. Keep the guest document and
delegated-account boundaries unchanged. The [discovery cases](../../../bins/setjoind/tests/jmap_other.rs)
exercise both keys against the real session endpoint.

### Blob upload and download

Upload stages the measured bytes, calls `blob_upload_account` with the
authenticated actor and quota policy, and promotes the canonical object
after commit. Upload writes no mailbox audit.
Token minting, download and token redemption require the exact selected mailbox,
the full message partition key, enabled actor and mailbox, lifecycle and live
read authority before metadata, validators, ranges or S3. Invalid selectors
return unavailable. Delegated responses use `private, no-store`. Apply download ETag conditions before the
[shared byte-range parser](../../http-wire/DOX.md#responses). Preserve
range framing and untrusted-content headers. The [download tests](../../../bins/setjoind/tests/jmap_other.rs)
check full, partial, disjoint, conditional and foreign reads.

The server does not issue or accept client ingestion receipts. Removed
methods yield `unknownMethod` per call. The other calls in a valid HTTP or
WebSocket batch still run. See the [batch tests](../../../bins/setjoind/tests/jmap_batch_delegate.rs).

Attachment transfer accepts one JSON object of at most 4,096 bytes with
exactly the string fields `accountId` and `sha256`. Reject repeated keys
after JSON escape decoding before issuing any token. Attachment transfer
writes no rows. Bind actor, device and platform on the lookup. Use the
policy reducer's exact JSONB text for the generation digest
and the same attachment scope as download. `http::transfer::Signer` mints
a fresh UUID with a 300-second lifetime. Tests check the existing public
vector, identity and device binding, freshness and expiry on repeated requests.

### Identity and submission (#317, #328, #356)

`Identity/get` and `Identity/changes` validate a personal account and use
`users.updated_at` at microsecond resolution for state. The list includes
personal primary and alias identities. Retired `d` selectors are missing. Delegated senders are discovered on their own enabled accounts. Respect `ids` and
`properties`, retaining `id`. `Identity/set` uses
`jmap_identity_set_batch`. Reducers
enforce alias ownership, user state and per-item errors. SQL faults become
`serverFail`.

Under V025, delegated `EmailSubmission/*` calls require `send_as` or
`send_on_behalf` through `Gate::Submit`. A delegate with only `full_access`
can still edit shared drafts and participate in mail work through
`Gate::Collaborate`. Both account resolution and writes enforce the
[mailbox capabilities](../../authz/DOX.md).

`EmailSubmission/get` reports missing and malformed IDs in `notFound`.
Query applies `before`, `after`, `undoStatus`, `emailIds`, `identityIds`
and `threadIds` filters and counts matches before paging. Cancel calls
`message_cancel` for the authenticated mailbox. A submit-only inline undo
returns `restore=memory` after retiring the stage. Editable sources use `restore=draft`. Set merges
`onSuccessUpdateEmail` patches by creation ID and calls
`jmap_email_submission_set` with the authenticated actor. Submission uses
the worker for local recipient fan-out. Lock the submission under the
authenticated actor, mailbox and operation before taking parent row locks.
Reconcile every submitted key with exactly one creation ID or refusal type.
Only a batch with at least one creation writes a `jmap/submission.set`
receipt, once per transaction. All-rejected batches and cancellations
write none. Reducers own state, journal and notifications. The executor
accumulates top-level `createdIds`.

Targeted mailbox revocations also reach the named user’s non-guest connections
without a data subscription. The hub keeps attached generation checks and
never adds a subscription to deliver this control frame.

For [V017](../../../../sql/DOX.md#delegated-send-v017), use a delegated account
with submission capability. A single inline creation requires the vendor mail
capability in the batch, an explicit delegate mode and inline content. It cannot
carry a draft id, patch or signing and encryption request. Existing drafts retain
S/MIME preparation. The adapter normalizes delegated originator and blind headers
on inline and object-backed wire before assembly or crypto. Encryption requires
exactly one live sender row at the original receipt timestamp. Cancellation of
a prepared plain or signed delegated draft reopens the original source. When
only the delegate retains a copy, the shared result uses the draft identifier
or an inline submission identifier, with a null inline emailId.
The reducer verifies prepared authority, source fingerprint,
lease and attachment metadata under locks. Send-as projects the shared identity.
Behalf projects shared From plus the actor as Sender.

The [outbound MIME adapter](src/http/smime_outbound.rs) assembles attachments,
signs and encrypts with actor-scoped keys before submitting
`p_processed_raw_ref` and `p_is_encrypted`. Requested signing fails closed.
Reply drafts retain the local parent ID and received timestamp. An owner
reply counts at submission or deferred release. Approval preserves the
original parent even if the draft is removed. Only a persisted return to
Inbox counts for the [rescue contract](../../../../sql/DOX.md#rule-attribution-and-rescue).

The REST actions under `/api/messages/{id}` do not create submission
receipts. Undo runs `undo_send` on the request pool,
scopes queue deletion to the mailbox and reports 410 after the window
expires. Recall resolves a sender-owned mailbox, including secondary owned
mailboxes, then checks the sender or alias and five-minute window.
`recall_message` runs on the worker, requires a Sent source, serializes by
Message-ID and rejects repeats with `alreadyRecalled`. Recipient writes,
audit and pushes commit in the reducer transaction.

The [submission tests](../../../bins/setjoind/tests/jmap_submission.rs)
interrupt the worker before COMMIT and after its acknowledgement. Both
responses report an unknown outcome. Each uncertain submission with at
least one accepted creation includes its operation ID in the method error
on both transports. HTTP sets `X-Operation-ID` only when exactly one such
call exists in the batch. Cancel, undo and recall omit the header.
`TxFactory::lookup_submission`
requires fresh submit authority. Check the scoped marker alongside all
observed rows to distinguish an absent operation from a single commit.

### Live push and presence (#318, #319)

[WebSocket](../../../tests/conformance/jmap/push/README.md), [EventSource](../../../tests/conformance/jmap/sse/README.md)
and presence share one `ConnectionRegistry`. A verified user, resolved
mailbox and chat entitlement determine presence. Dropping a connection
removes it from the registry. User and mailbox eviction invoke callbacks
outside the lock. Shutdown permanently closes registration. The default
1,000-client limit covers both transports. Drop the event body to release
its permit and session guards.

`GET /api/chat/presence` preserves the trimmed spelling of numeric ID keys.
Members can read directory-wide presence. Guests see only channel
co-members through a scoped membership query. Outsiders and missing IDs
both yield false. Invalid encoded query bytes fail at the front door.
Ignore query pairs containing semicolons. Invalid decoded IDs yield the
shared problem response.

Both transports use the direct notification dispatcher, with independent
bounded queues for state, revocation and application events.
Only mail-entitled members subscribe to `tag:<mailbox>`. Both transports
track `mail` for periodic eviction and recheck it before reading or emitting
`Email`, `Mailbox` and `Thread`, including the initial EventSource snapshot.
`push_state::tokens` returns `unavailable` for each failed lookup.
Batch mailbox events for 20 ms and send controls
ahead of the new state. Read authoritative state from PostgreSQL.
A WebSocket frame must pass its own admission check before dispatch.
Preserve outer request IDs, created IDs, inner call order and numeric
precision across result references.

EventSource prefers a Bearer header to a cookie. Cookie requests require
an allowed origin. Verified members use the primary mailbox. Guests have
no mailbox and receive only eligible application events. Membership,
entitlements and Drive admin permissions are revalidated during the
stream lifetime. Encode each line of raw JSON with a separate data field.
Lifetime tests check clean revocation and explicit write deadlines.
See the [profile cases](../../../tests/conformance/jmap/push-profiles/README.md).

## Mailbox-less discovery (#406)

The discovery branch accepts active guests using verified user proof and
returns the minimal guest capability object before constructing a
mailstore scope. Delegated
reads use `setjoin_authz::mailbox::can_read` under the authenticated user
with a current grant and per-request revocation checks.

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
