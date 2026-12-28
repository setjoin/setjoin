# JMAP transfers, submission, push and guest discovery

## Discovery and HTTP peripherals (#316)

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
`jmap_identity_set_batch` for the verified owner. Non-null `ifInState`
returns `invalidArguments` before writing. Reducers
enforce alias ownership, user state and per-item errors. SQL faults become
`serverFail`. The timestamp alone cannot identify which primary or alias
fields changed. An exact current `sinceState` returns an empty delta. For
any other token, including an empty or future state, return
`cannotCalculateChanges` so the client refreshes with `Identity/get`.
The [mounted tests](../../../bins/setjoind/tests/jmap_batch_delegate.rs)
check alias edits, address claim generation and the unchanged account,
recipient and delegation records on HTTP and WebSocket.

Under V025, delegated `EmailSubmission/*` calls require `send_as` or
`send_on_behalf` through `Gate::Submit`. A delegate with only `full_access`
can still edit shared drafts and participate in mail work through
`Gate::Collaborate`. Both account resolution and writes enforce the
[mailbox capabilities](../../authz/DOX.md).

Send-only delegates retain submission metadata and Mailbox/get rights.
Submission get, query and set still use the Email counter for their own
state fields. This does not authorize Email/changes, Thread/changes,
message bodies, snippets or attachment downloads. Mailbox/get reports
its own mailbox state. The [mounted checks](../../../bins/setjoind/tests/jmap_batch_delegate.rs)
exercise both transports and grant revocation.

`EmailSubmission/get` reports missing and malformed IDs in `notFound`.
Query applies `before`, `after`, `undoStatus`, `emailIds`, `identityIds`
and `threadIds` filters and counts matches before paging. For `identityIds`,
only the canonical `i<user>` from the selected account's owner matches the
mailbox. Translate it once before the pinned metadata query. Pending sends
have no alias binding. An alias alone, a raw mailbox ID, a delegate's
personal ID or a malformed identity list matches nothing. The caller
needs no extra content or push-state read. Cancel calls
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
content reads use the verified mailbox principal and a live `read` or
`full_access` grant. Sending alone permits staging new uploads for the
authenticated actor. Download rechecks the exact attachment and mailbox.
