# setjoin-jmap — DOX (#214)

The [server contract](../../../AGENTS.md) applies.

[Method contracts](methods.DOX.md) cover shared calendar occurrences, contact cards,
mail commands, Core and Blob metadata, and request validation.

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

HTTP and WebSocket [resolve `#argument`](src/http/ws_request.rs) within one
request. Require strings for `resultOf`, `name` and `path`. Find the first
earlier response with that ID, then match its name. An empty `resultOf`
matches an empty ID. An empty `path` selects the whole result. A missing or
null field, empty name, mismatch or unresolved path yields a per-call
`invalidResultReference`. Supplying both `argument` and `#argument` yields
`invalidArguments`.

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


## Mail command contracts

See [Email reads, writes and recovery](methods.DOX.md#mail-command-contracts),
[message REST routes](methods.DOX.md#message-rest-routes-469-jmap1b) and
[request validation](methods.DOX.md#request-and-response-text-760).

## Mailbox methods (#316, JMAP2)

`mailbox::read` runs get, query, changes and queryChanges reducers under the
authenticated mailbox. Malformed IDs appear in `notFound`. Requested
properties always include `id`. The owner's `myRights.maySubmit` is true.
Send-only delegates can discover rights through `Mailbox/get`. They see
`maySubmit` without `mayReadItems` or any message or thread counts, even
when explicitly requested. Other mailbox reads require `read` or `full_access`.
These grants and ownership confer [`maySetSeen`](methods.DOX.md#mail-command-contracts).
Only ownership or `full_access` grants `maySetKeywords`.
HTTP/1.1 responses larger than 2 KiB use chunked framing.

In `Mailbox/query`, omitting `filter.parentId` includes all matching levels.
An ID selects direct children. Both use the numeric mailbox counter.
An explicit null selects only roots and returns `state` as `root1-<counter>`,
including `root1-0`. For the same root filter, `Mailbox/queryChanges`
returns empty `added` and `removed` lists only when `sinceQueryState` matches
the current token exactly. A stale root token or a numeric token from before the
[V036 upgrade](../../../bins/mailctl/tests/v036_upgrade.py) raises `BZ011`
even at the same counter. On `cannotCalculateChanges`, rerun `Mailbox/query`
to replace the cached list.

`Mailbox/set` takes the mailbox lock and compares a non-null `ifInState`
to the exact mailbox state token before calling `jmap_mailbox_set_batch`
once. The response spans the initial and final states. The wrapper owns
the atomic phase order and merges results from the effect-owning reducers.
The transaction adds no operation receipt or extra
mailbox audit. Only the verified context determines actor and database scope.

`Thread/get`, `Thread/changes` and `SearchSnippet/get` use the same scoped
read adapter. Omitted thread IDs select all non-deleted threads. Validate
state tokens first. Expose only the permitted validation message on
`BZ040`. Foreign threads and messages appear in `notFound`.

### EAS FolderSync (#1560)

The [cursor guard](src/eas_foldersync_cursor_guard.rs) diffs complete JMAP
hierarchies and plans reverse mailbox changes. Stale, foreign or revoked
checkpoints fail closed. The caller owns persistence.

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

See also [guest discovery](discovery.DOX.md#mailbox-less-discovery-406).

### Scoped Agent audit discovery

On signed admin requests, [session discovery](src/http/discovery.rs)
checks audit permissions against the live [Agent authority](../../authz/DOX.md#agent-audit-authority).
Keep a generic audit key only when it qualifies for the global gate.
For a scoped viewer the vendor mail capability adds `admin.agentAudit`
with boolean `query`, `export` and `accessOnly`. The last field is true
when only Agent audit adds Access to `admin.consoles`. An unavailable
principal supplies no audit access, even if signed claims list audit keys.
A valid OU assignment keeps its entry when a separate global grant also
covers the action. A global export grant never turns an OU read grant
into global Logs access. The hint contains no OU identifiers and confers
no authority to read entries. Each request rechecks its scope.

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

See [transfer limits, authorization and HTTP ranges](discovery.DOX.md#blob-upload-and-download).

### Identity and submission (#317, #328, #356)

[Identity and submission contracts](discovery.DOX.md#identity-and-submission-317-328-356)
cover delegated sends, cancellation, recall and receipt lookup.

### Live push and presence (#318, #319)

See [subscription checks and connection lifetime](discovery.DOX.md#live-push-and-presence-318-319).

## Organization templates (U02 Stage A #986)

[`setjoin_jmap::org_templates`](../mail/src/org_templates.rs) plans saves for a verified
organization editor. Insert and reply previews require live membership, a matching
draft owner and the current approved template revision from the caller's catalog.
Only generic fonts at 12–36 pt and solid black/white pairs are admitted.
Render the blocks as literal text in reading order. Plain text preserves their
contents with one LF between blocks and fails above 128 KiB.

The module performs no I/O, HTML rendering or stationery import. Existing
`EmailTemplate/*` handlers are unchanged. Synthetic unit tests cover the planner.
Outlook Classic comparison and assistive technology checks remain pending.

## Cross-terminal notifications and accessibility

The [A18 Stage A verifier](src/notification_a11y.rs) (#984) lives in
`setjoin-jmap` after the mail crate rename (#252). For each reader in the
[Webmail matrix](../../../../webmail/DOX.md#cross-terminal-notifications-and-accessibility-984),
it checks nine zh/en/de paths for reading, sending and meeting responses,
including keyboard exit, focus, announcements, contrast and reflow at 200%.
Missing paths stay pending. A synthetic pass covers only that reader.

Share up to 256 receipts across devices per tenant, actor, mailbox and generation.
Receive, reconnect and click require fresh checks with increasing sequences.
Only the original terminal can open once on a private surface.

The [Stage B guard](src/notification_preference_guard.rs) checks device DND,
channel opt-in and daily UTC quiet hours. Locked, shared, uncertain or hidden
previews expose only category and severity.

[Unit tests](src/notification_a11y/tests.rs) use synthetic data only.
Live delivery, second-device replay, revocation and isolated Outlook Classic
and Windows screen reader comparisons remain pending. No runtime wiring.

## Mail follow-up tasks

Stage A (#979, A08) lives in [setjoin-jmap](src/mail_task.rs), the
mail crate renamed in #252. One in-memory plan represents a single linked
task. Completion or cancellation clears its flag and reminder. The task and
calendar keep the deadline. Fresh task access governs the body, calendar
access gates the agenda, and only the owner with a live message ID and
matching received instant sees the reference.

The plan accepts titles up to 512 bytes and bodies up to 16 KiB. Initial
reminders may precede or equal the deadline. A snooze can pass it. Reconnects
reuse the plan and each task fires once per absolute microsecond timestamp.
[V020](../../../../sql/DOX.md#mail-tasks-and-reminders-v020) owns durable
delivery and reconciliation across multiple linked tasks.

Run the [synthetic tests](src/mail_task/tests.rs) from `server/` with
`cargo test --locked -p setjoin-jmap --lib mail_task::`. Live integration,
second-device delivery and Outlook Classic comparison remain unverified.

## Native My Day (U07 Stage A #1020)

[my_day](../mail/src/my_day.rs) runs in memory under [setjoin-jmap](src/lib.rs).
Each day holds up to 256 ordered task IDs for one tenant, user and mailbox.
Reordering requires a permutation. Removal only changes membership. Completion
targets the original task and leaves status and timestamps to its native writer.
At the next local date in the user's IANA zone, open tasks carry forward in
order. Missing originals, mixed scopes and backward dates reject the plan.

The synthetic unit cases cover up to 4,096 input tasks and local midnight
across DST. No persistence, cloud dependency or Microsoft To Do sync claim.
Outlook Classic and separately authorized To Do comparisons remain unverified.
