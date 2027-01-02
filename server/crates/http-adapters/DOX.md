# HTTP adapters

[setjoind](../../bins/setjoind/DOX.md) owns listeners, route ordering and the compiled Edge dispatch table. This crate defines `Intercept` and the streaming request context. It binds admission, client identity, scoped databases and external stores to [JMAP](../domains/jmap/DOX.md), DAV, collaboration, Drive, Meet, [blob transfer](../domains/blobs/DOX.md) and public HTTP handlers. It contains no executable entry point.

Derive actor and mailbox scope from verified credentials. Retain the host's membership resolver when attaching an administrative worker store. Keep trusted proxy changes behind the configuration publisher. Callers receive a read handle so in-flight connections see reloads. Never grant in-process issuance or construct raw principals here.

`guests_input` reads named guest request objects, checks exact JSON field names and preserves explicit nulls for nullable values. See [guest lifecycle](../domains/guests/DOX.md) for the profile and invitation rules.

Session admission follows the EdgeContract mount. A literal root pattern such as `/api/openapi.full.json` keeps its leading segment. Mounted API patterns receive the inner path.

[Drive and sharing](../domains/drive/DOX.md) return results only after the read transaction commits. A missing oversight user returns 404 and a failed lookup returns 500. Sharing defaults accept a complete document up to 1 MiB on the admin route. ACL, lock and watch commands use separate field sets with a 16 KiB bound. The [Drive version handlers](../domains/drive/DOX.md#sub-router-b-275) preserve 201 replay receipts and report missing original content as 404 with `BZ139`. A version save under another editor's hard checkout returns 423 with `holderId`.

The [restore adapter](src/drive/b.rs) reads historical bytes only for
an authorized scope change, bounds every read and conditionally creates the
destination. The saved version's manifest determines retention on both
creation and replay. An uncertain post-commit lookup returns the receipt
with `wormPending` set.

The Drive version protection command accepts exactly one boolean field,
`deleteProtected`. The adapter rejects extra identity fields and duplicate
keys before invoking the [scoped write](../domains/drive/DOX.md#sub-router-b-275).
Chat and Meet governance denials preserve BZ175 as HTTP 403.

Drive native-token issuance uses the same response functions for local signing
and the delegated Auth service. Return the request ID, no-store directive
and API headers on success and on refusal. Keep the CSRF check before
credential processing and forward PolicyGate challenges unchanged.

[Notes](src/notes.rs) serves the 37 `/api/notes/*` routes (family 23) behind
`feature.notes` (missing/off -> 404) and the explicit fail-closed `notes`
entitlement (403 + best-effort `app_blocked` audit; a lookup error returns
503 without an audit). Writes require exactly one nonzero
`Idempotency-Key` UUID and strict bounded JSON; errors use no-store RFC 9457
Problem Details with uniform 404 `notes_not_found`, the BZ334–BZ345 mapping and
unexpected privilege errors mapped to 500. Cross-section moves require an
explicit target tree version; page creation reads the section id from
`/api/notes/sections/{id}/pages`.
Membership and attachment DELETE require one strong `If-Match` tag
(`"acl-12"` or `"page-7"`). Attachment POST and pages-with-attachments
accept multipart data with strict JSON `metadata` and up to eight `files`
totalling at most 100 MiB. The caller needs live access before upload and
again at publication. Downloads check the current generation even for
HEAD, Range and conditional requests. Cancellation before headers returns
404. Storage failures return 503. All download responses use
`Cache-Control: private, no-store`.
JSON bodies use a 512 KiB cap except POST `/api/notes/imports` (2 MiB).
See [Outlook imports](../domains/notes/DOX.md#outlook-imports) and the [Notes contract](../domains/notes/DOX.md).

The [CardDAV directory](../domains/calendar/carddav.DOX.md#global-address-list)
uses the worker credential for visibility-filtered reads. Propagate query, row
and rollback failures to the domain before returning members. A failed
[CalDAV timezone refresh](../domains/calendar/DOX.md#caldav-http-slice-426)
invalidates the whole cache so the next request reads the owned definition.
Verify both paths with the `carddav` and `caldav` targets.

Verify listener behavior through `setjoind` integration suites, including `suite_misc`, `suite_serial_mailsec_jmap` and `suite_calendar_mail`. Run the family-isolation guard and the library tests with their assigned database wrappers.

## ERP HTTP

[`ErpHttpRouter`](src/erp_http_router.rs) defaults OFF (404 before host lookup
or body reads). The [optional gateway binding](../../bins/setjoind/DOX.md#optional-http-services)
requires explicit boot configuration. Only exact `POST /erp/{reducer}` paths
from the 44-entry [catalog](../edge-contract/DOX.md#erp-reducer-contracts)
dispatch. Unknown paths return 404 and other methods return 405.
The host supplies fresh evidence. V030–V034 own validation and execution.
The router requires direct users and checks V031–V034 admission before buffering. V032 binds the verified user before reading and checks the factory principal again.
Errors use RFC 9457.

## MAPI ICS admission

[`MapiDispatchService::dispatch_ics`](src/mapi_dispatch.rs) (#1557) handles a
server-local [checkpoint](../http-wire/DOX.md#mapi-ics-checkpoints) POST.
It is unmounted and defaults off. The host authenticates a single credential
and supplies the transport session, sealed mailbox principal and `SyncBatch`
(authorized folder, configuration, page limit and offline changes). The
[ICS adapter](src/mapi_ics_sync_adapter.rs) binds the tenant, mailbox, folder
and configuration to the actor, generation, impersonator and grant in
`SyncStream`. A zero generation or `Refusal::Revoked` revokes the session,
evicts its handles and returns 403.

`IcsHost` serializes each stream across transports through commit and delivery.
Load the independent durable floor and fresh authority, check the submitted
checkpoint against that floor and supply a bounded page with the latest
pre-upload state of every OST target. Recheck live access at delivery.

- Downloads require `require_read()`. Deliver the delta before saving the
  checkpoint. An unchanged final page needs neither step. Downloads never push.
- Edits and deletes require `require_mutate()` (owner or `full_access`) before
  reading the body. `OstUpload` carries that capability and the changes. Keep
  the original payloads. Compare offline base keys with independent saved and
  current keys even when the remote page is unchanged. The first conflict in
  batch order returns 409 with a local `ConflictDetected` item and reason.
  Retain both versions for resolution.
- In `IcsHost::compare_and_swap`, recheck authority, the full floor and item
  keys in the write transaction. Apply the batch and call `SyncCommit::prepare`
  before saving the resulting checkpoint in that transaction. Reserve page
  capacity for the upload. Deleted IDs must leave IdsetGiven and enter the
  retired set. Return the committed `PendingSync` with the entire delta from
  the floor. Only committed mutations wake live registrations with
  `ObjectModified` and `Properties::TooMany`. Then deliver the committed delta.
  If delivery fails, retain the committed result for recovery without
  reapplying the upload.

Success returns 204 with a local `SyncReceipt` containing checkpoint bytes and
the `more` flag. Failures withhold the receipt. `HostError::Revoked` maps to
`Refusal::Revoked`, `HostError::Unavailable` (including an unknown commit
outcome) to 503 and `HostError::Sync` to the typed checkpoint or conflict
error. The standalone `MapiIcsSyncAdapter::handle` only previews a transition
and returns `PendingSync` locally on success. Verify download ordering in the
adapter tests and upload ordering and revocation in
[`mapi_http_e2e`](tests/mapi_http_e2e.rs).

## MAPI store, ICS and directory admission (#1555, #1557, #1558)

The unmounted [guard](src/mapi_nspi_oab_admission.rs) checks the live transport
grant and tenant, company and mailbox before store access or ICS download.
It compares the checkpoint with the saved stream floor. Only NSPI unavailability
allows independently authorized OAB planning. The host verifies downloads and
rechecks access before delivery. A submit-only binding can create drafts and
submit. It grants no store, ICS or directory read. FullAccess alone cannot submit.

For retained EMSMDB Execute, `ProtocolHost::mapi_execute_binding` supplies the
transport and current grant. [`ReplyCheck`](src/mapi_http_handler.rs) forwards
the original bounded request and retains its decoded operations, MaxRopOut
and request ID. [`MapiBinding::dispatch_execute`](src/mapi_dispatch.rs) holds
the transport lock, runs the typed callback against a staged object table
and validates the actual encoded reply before publishing the table and handle
counter. For [core ROPs](../http-wire/DOX.md#mapi-execute), compare the complete
live and proposed tables in issuance order. Releasing a logon retires its
children, including those omitted from the request. The byte-only callback
cannot infer such ownership from incoming handles.

When a bound [store](src/mapi_emsmdb_adapter.rs) enables
`MailboxStore::resolve_message_properties`, the session accepts
`GetPropertiesSpecific` only as a single operation without free/busy tags.
Before checking MaxRopOut, it requires every nonempty handle to be unique
and live under the requested logon. The indexed handle must name a message
opened read-only. The callback receives its folder ID and MID through
`Operation::Execute.message` and must recheck current mailbox access.
Other stores retain the original callback and free/busy behavior.

The [unmounted Inbox fixture](../../bins/setjoind/DOX.md#exchange-postgresql-fixtures)
opens a `FlatTable` with a zero-flag `GetContentsTable` reservation. It retains
up to 16 ordered rows, the original read capability, impersonator, session
scope and a weak reference to the issued handle. The host rechecks the whole
snapshot, including receipt and version fields, before each operation and
again before delivery. Releasing the table or its logon expires the lease.

`TableRequest::execute_flat` rebuilds a [borrowed table](src/mapi_rop_table_adapter.rs)
under the original identity and checks the current grant, scope and lease.
Before sizing the reply, `SetColumns` requires one to three distinct tags
for FID, MID or read state. `QueryRows` requires a committed projection and
one to 16 forward rows. It supports `NoAdvance`. Only a successful response
updates the projection and cursor. A short reply preserves both for retry.
Other stores can still use `TableRequest::execute` with their own schema.

An Execute error never publishes the candidate. `ecBufferTooSmall` (`0x047d`)
requires zero flags and empty RgbOut. Retry the original input with a larger
budget. Cancellation and invalid replies preserve prior handles unless the
transport was revoked. NSPI has an independent reservation. Failed or cancelled Bind and Unbind leave
its previous binding intact. In P05, the unmounted `RetainedMapiTransport` pairs
its decoupled EMSMDB and NSPI slots with `mapi_http::validate_nspi_headers` and
`validate_ping_headers`, leaving the stock adapter routes unchanged. See
[MAPI HTTP cases](tests/mapi_http_e2e.rs).

## Exchange requests

Both EWS entry points use the [wire operation table](../http-wire/DOX.md#ews-soap-dispatch).
The [dispatcher](src/ews_dispatch.rs) checks the live actor, mailbox and
generation and the host's trusted tenant and mailbox binding before and after
reading the entity. Supply `EwsHost::mailbox_scope` independently of SOAP.
Both gateways require mutation authority for batch writes and saved drafts.
`SendItem` and both sending modes of `CreateItem` require owner or explicit
`send_as` authority under V025. A send-only grant permits no content reads.
The dispatcher passes the decoded item or availability request to
`EwsHost::oof`. Both gateways require mailbox ownership
for all delegate operations, `UpdateFolder`, `SetUserOofSettings`, `Subscribe`,
`Unsubscribe` and `GetStreamingEvents`. `GetEvents` requires read access and
the host must verify the subscription belongs to the principal. The folder
adapter also checks target permissions.

`GetItem` requires read access. For multiple IDs, decode the complete
`IdOnly` request as `GetItemBatch` before any lookup. By default the dispatcher
calls `EwsHost::read` once per position with a single-ID envelope. A host
opting into `supports_get_item_batch` receives the original envelope once
and must answer from one snapshot. Both paths validate one typed result per
position, including duplicates, under a shared 1 MiB response budget.
For saved drafts, reuse the `CreateItem` ID and ChangeKey in `IdOnly` reads.
Keep `ErrorInvalidChangeKey`, `ErrorItemNotFound` and `ErrorAccessDenied`
in their original positions. A missing, extra or mismatched result
or an HTTP 401 or 403 withholds the batch.
A singleton goes directly to the host for projection checks. See the
[production read and audit contract](../../bins/setjoind/DOX.md#exchange-http).

Batch writes validate the complete SOAP request before target lookup.
Invalid shared fields return HTTP 400 with `ErrorSchemaValidation`. More than
100 items returns HTTP 413. Individual refusals retain their request positions.
`EwsHost::execute_batch` receives only eligible mutations. Return
`BatchResults::Updated` for `UpdateItem` with one result per mutation in order,
including the committed mailbox, item ID and ChangeKey for every success.
Missing, foreign or malformed receipts withhold success. Other batch operations
use `BatchResults::Status`.

Host reads allow 256 XML elements, 100 IDs, pages of up to 100 entries and
up to 512 changes per item sync. `ResolveNames` accepts an optional bounded
`ParentFolderIds` before one nonblank `UnresolvedEntry` of up to 256 UTF-8
bytes including the full spelling of predefined and numeric XML references.
Check for nonblank text after resolving references. Apply the tenant's live
address book visibility rules in `EwsHost::read`. Validate read fields and signed cursors
against the bound account. Recheck targets and grants in the owning transaction.
Only the notification adapter can return a live stream. Other HTTP 200 replies
require a bounded SOAP response for the requested operation with an EWS response code.
Unsupported or malformed operations, access denials and missing or invalid
results produce SOAP faults. Missing or revoked credentials retain the HTTP
401 challenge. Verify the operation manifest and refusals in `ews_dispatch`
and `ews_handler` and the host boundary in `ews_dispatch_e2e`.

The [EX13-20 mailbox adapter](src/exchange_deletion.rs) (#1568) takes the
authorized `MailboxScope` separately from live mailbox and message rows.
Any legal, litigation, In-Place or version protection blocks a purge,
including a move into Purges. Incomplete protection evidence also blocks it.
`QuotaSnapshot` checks projected bytes against inclusive IssueWarningQuota,
ProhibitSendQuota and ProhibitSendReceiveQuota limits. An admitted submission
tracks one attempt per envelope ordinal. Recheck authority and live state in
the owning transaction. These in-memory checks run independently of the
[assessment artifact worker](../domains/mailboxes/RUNNER_EXCHANGE.md#exchange-replacement-294).
Verify with `exchange_deletion::mailbox_tests`.

[setjoind](../../bins/setjoind/DOX.md#exchange-http) selects exact raw paths
for the optional Exchange and Drive Git router. Disabled routes return 404.
For explicit providers, [`ExchangeProtocolRouter::dispatch`](src/exchange_protocol_router.rs)
requires `ProtocolHost::exchange_auth` on each enabled Exchange request (#1552).
The gateway inserts the credential's original mailbox `AuthorityKey`. The host
supplies the trusted tenant profile, verified TLS version, session for the
single Authorization credential and a fresh live principal and grant.
Apply the [identity policy](../domains/identity/DOX.md#exchange-authentication-profile-1552)
before method disclosure, service lookup or body reads. Autodiscover, EWS,
ActiveSync, MAPI/HTTP, NSPI and OAB each require their own mechanism listing.
Basic also requires tenant opt-in. The router classifies both Negotiate and
standalone NTLM for hosts that verify them. The [setjoind gateway](../../bins/setjoind/DOX.md#exchange-http)
restricts standalone NTLM to MAPI and OAB with a matching HTTPS verifier.
Check the tenant, protocol and TLS floor before classifying credentials.
Denials at this step return 403 without
`WWW-Authenticate`, even when Authorization is absent.
Missing authentication, expiry, revocation and mismatched tenant, actor,
session, mailbox or generation return 401. The host's eviction callback
must discard the verified session's retained state on live denial.
Recheck at each heartbeat and bound waits by the original session expiry.
Drive Git and setjoind's separate full-request service dispatch keep their
own admission paths.

The request host supplies a
sealed mailbox principal for Autodiscover, EWS and MAPI, authorized device
state for ActiveSync and a live address book policy for OAB. Check the policy
against the validated publication before revealing allowed methods.
For NSPI the router checks the live grant and `MapiBinding` tenant and passes
the original request to `MapiDispatchService`, which checks session ownership
and directory scope before calling `ProtocolHost::execute_nspi`.
Bind each Git grant to the exact mount and gateway authority. Never read a
discovery body. Check the live Drive grant, method and singleton LFS media
type before buffering a batch. Reauthorize specific operation targets in the
owning transaction. Verify with
`cargo test --locked -p setjoin-http-adapters --lib exchange_protocol_router`.

The in-memory [Exchange GA scorecard](src/exchange_ga_scorecard.rs) (#1527)
implements the [ARCH-048](../../../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md#5-exchange-clean-room-ga-exit-gate)
gate for 4 clients × 7 live journeys. Each pair must appear once. Outlook
2024 LTSC, Android Outlook and iOS Outlook need evidence for all 21 passes,
including revocation across all six protocols and zero lost or duplicated
messages at cutover. Valid iOS Mail probe outcomes are informational.
V1 excludes public folders (#990), Hybrid deployments,
database availability groups and Exchange PowerShell cmdlets.
The [offline validator](../../../scripts/qualify/exchange_4client_evidence.py)
reports these fixed exclusions in `v1_exclusions` and always emits
`ga_approved: false`. It requires 24 distinct revocation probe references
across the four clients and six protocols, even when iOS Mail does not
observe the disable. Run `--self-test` to check the matrix, capture integrity,
probe reuse and UTC bounds. Each probe needs a verified observation even
when it fails.

`exchange_ga_scorecard` checks structure only. For release decisions call
[`evaluate_verified_release_readiness`](src/exchange_evidence_bundle.rs)
(#1530, #1531) with an independently pinned candidate SHA, server build,
fixture ID and topology. The gate binds each SHA-256-verified JSON object to
its cell and provenance, requires distinct digests for required passes, then
checks the matrix. In each `verify_bundle` call, every client, including the
iOS Mail probe, must use one exact `client_build` across all journeys through
cutover. Builds may differ between clients. A change from that client's first
accepted build returns `ClientBuildMismatch` at the offending record index
and withholds the scorecard.

Required cells must carry `"outcome": "pass"` in the payload.
Use exact enum variant names in JSON. Duplicate keys,
unknown fields and trailing bytes fail verification. Required AD evidence
needs a client observation and six distinct protocol probes with 401 or 403
responses. Cutover reconciles a nonempty unique source inventory against
destination IDs and requires a matching run receipt with verified write fencing.
The verdict retains the candidate and topology. Exchange 2019 lab evidence
cannot qualify SE CU1 or customer acceptance. Callers establish artifact origin.

The [Journeys 1–6 harness](tests/exchange_ga_journeys_1_6_e2e.rs) (#1530)
runs in process with disposable PG17, the conformance DB gate and
`DB_APP_DSN`. Select `--test exchange_ga_journeys_1_6_e2e` with
`REQUIRE_DB=1` for a mandatory run. It checks one automated LTSC profile
under `Ex2019Lab` and verifies sanitized JSON in memory. The fixture supplies
session lookup and EWS search and fetch fields, passes iTIP attachments to
calendar reducers, and simulates a client restart. On all six gateway routes
it verifies 403 after shared grant removal and 401 after individual session
revocation or LDAP disable. The first two cases also check continued access
for the unaffected mailbox or session. The separate
`offline_revocation_evicts_retained_state_on_each_first_replay` test exercises
router eviction without a database. Real Windows and mobile client runs,
AD integration and migration evidence remain separate.

### EWS streaming delivery

[`EwsStreamingNotifyAdapter`](src/ews_streaming_notify_adapter.rs) resolves the
ordered list of distinct IDs together. Check the exact count, owner and each ID,
and open all subscriptions exclusively before polling any. A failed open releases
the others. The shared response multiplexes ready frames. A Closed or Missed
frame ends the entire response.

After an asynchronous authority check, consume `DeliveryCheck::can_deliver`
once for that frame and check every lease before release. Nonterminal frames
require the same live connection and a time strictly before its original
deadline, even after waiting for the queue lock. Terminal frames have detached
and still require live authorization. On failure drop the body immediately.
The next body poll acknowledges the preceding delivery. Until then, a live
reconnect replays a watermark-advancing page, including Missed, ahead of
new events. Once every subscription reopens, the old body cannot acknowledge
a pending page, even before the first replay poll. A failed or cancelled
open preserves the old body's ability to acknowledge it. Revocation clears
pending data.

### Autodiscover and OAB v4 (#1558)

[`AutodiscoverHandler`](src/autodiscover_handler.rs) intersects mounted EWS,
OAB and MAPI/HTTP routes with the authenticated mailbox's `DiscoveryPolicy`.
Repeated restrictions can only narrow publication. Without a policy, only
the primary address is eligible. Only a standalone handler with neither
restriction defaults to all three protocols. Check v2 availability before
alias lookup. ActiveSync returns 404 and `Autodiscoverv1` uses the external
server's POX URL.

Parse the full request before resolving distinct nonprimary addresses under
the verified grant. Require one exact [mailbox match](../http-wire/DOX.md#autodiscover)
per accepted alias. Preserve SOAP order and repetitions, reporting `InvalidUser`
or `InvalidSetting` in place. An incomplete first lookup returns 503. A complete
lookup with zero or multiple matches returns HTTP 404 for v2, POX error code
`500` or SOAP `InvalidUser`. Recheck all accepted aliases before delivery.
A missing, ambiguous or failed recheck withholds the entire response with 403.

[AutodiscoverOabService](src/autodiscover_oab_dispatch.rs) checks mailbox
read access and a nonzero generation before resolving settings for discovery,
SCP, SRV, mobile profiles, manifest verification and downloads. Any supplied
`AuthorityKey` must match the actor, mailbox and generation. Resolve the
tenant and address book policy (ABP) from the mailbox on every request.
Attach `LiveDirectory` when the grant can change during a request. Its callback
can only narrow access. The service rechecks the grant after preparing a GET
or reading the XML body of `POST /OAB/manifest/verify`.

The service accepts the legacy `/OAB/{filename}` and the NSPI path
`/OAB/{tenant}/{abp}/{filename}`. Scoped GETs require canonical positive
decimal IDs matching the grant, an exact published basename and no query.
[`ExchangeProtocolRouter::recognize`](src/exchange_protocol_router.rs) reserves
bare and numeric scoped artifacts plus a nonzero book GUID and basename.
It passes the complete raw tail. Only the full-request service understands
the numeric scope. The legacy provider matches a bare published name. A GUID
prefix grants no alias in either handler. `/OAB/manifest/verify` and the
mobile profile remain direct service calls outside this router.

[Publication](../domains/mailboxes/src/oab_v4.rs) checks the CRC of every
stored Full block, including on a Full-only retry. Reject unsafe names,
`oab.xml` aliases, reserved device stems and case-insensitive filename
collisions across Full and Diff. Bad names or a failed stored-block CRC hide
the entire publication. `PublishedBook::with_retained_parent` borrows a verified decoded
cache to replay a reference-based first Diff. Match tenant, ABP and address
list ID before fallback. Never serve the parent. Without it the first patch
must be literal to publish a chain.

[`PublishedBook::with_diff_expiry`](src/autodiscover_oab_dispatch.rs) retires
all patches at one deadline. The [handler](src/oab_handler.rs) then serves a
Full-only manifest and the same Full file. A broken chain or a Diff that
exceeds the wire expansion limit also falls back to a separately validated
Full. Patch URLs return 404 in either case. A supplied publication pin must
match the exact XML being served, including the Full-only XML after expiry.

[`Publication::verify_or_full`](src/oab_manifest_adapter.rs) authenticates
the scoped XML against its pinned SHA-256. Supply a `DeltaChain` with the
previously verified cache, staged patches and their shared deadline.
The method rechecks the live grant before returning any `VerifiedUpdate`.
`Current` keeps the cache without requiring Full bytes, even after patch
expiry. `Incremental` returns the revision and decoded bytes only after every
patch verifies. `Full` returns the verified 3.1 wire envelope when the
[planner](../http-wire/DOX.md#exchange-gateway-dispatch-1550-1551) chooses Full,
the cached size is invalid or the chain is unavailable, expired or corrupt.
Scope changes and sequence rollbacks fail without fallback.

### Exchange GA-2 Stage A

For #1530, [`exchange_ga2::verify`](src/exchange_ga2.rs) grades sanitized
black-box observations for [ARCH-048 journeys 1–6](../../../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md#5-exchange-clean-room-ga-exit-gate)
in memory. Supply a trusted positive tenant ID, run ID, 40-character lowercase
commit SHA and an independently pinned SHA-256 per client and journey. Each
JSON object (up to 4096 bytes) carries the same run, its client, an
`observation` keyed by journey, `no_binary_decompilation: true` and an `open_spec` citation
from the ARCH-048 list. See the [fixtures](src/exchange_ga2/tests.rs) for
the required observations. Run and test IDs use up to 64 ASCII letters,
digits, underscores or hyphens and start with a letter or digit.

Record all 24 cells once. All 18 Outlook cells must pass. Ordinary failures
carry a `gap` with an isolated `failing_test_id` and positive `tracking_issue`
number. iOS Mail (`IosMail` or `IosMailProbe`) failures remain visible without
blocking readiness. Invalid evidence and sends allowed after revocation
reject the run for any client. Journey 6 requires AD disable and six distinct
same-run protocol rows, each allowed before disable and denied afterward
with no stale session leak. An explicit `client_observed: false`
counts as a failed journey. Stage A performs no live probes and grants no
release approval. The seven-journey release gate still applies.

### ActiveSync folder and item synchronization (#1560)

For an enrolled partnership, attach a trusted [`SyncContext`](src/eas_command_adapter.rs)
to FolderSync, Sync and folder mutation requests. Bind it to the authenticated
tenant, mailbox, device and enrollment. Hosts must bump the nonzero
`SyncContext::grant_generation` on policy rotation, revocation or a change in
item visibility so old responses cannot replay. The dispatcher rejects zero
and `u64::MAX`. Verify live policy on every request, including retries.
Persist Provisioner denials and wipes even on failure.

Serialize access through one `SyncStore` per partnership. Keep the enrollment
counter across device deletion. The host persists `SyncState` with a shared
high-water mark, folder membership and key, per-collection keys and the last
replay receipt for each scope. Replay requires the same previous SyncKey,
request bytes, protocol version, final wire PolicyKey and independent grant
generation. An exact retry replays the saved bytes without repeating writes,
even after another collection advances the shared key. A failed continuation
commit preserves the last receipt. The [dispatcher](src/eas_dispatch.rs)
checks the wire key before translation and rechecks the live binding after
the body read. Never substitute a process-local key or reconstruct a saved
key from today's offset. Match both values and the version on a hierarchy
status 9 or collection status 3 reset before accepting a new zero baseline.

FolderSync owns the hierarchy checkpoint. Enrolled FolderCreate, FolderUpdate
and FolderDelete require a live owner's `SyncStore::folder_writer` even on
retry. Without it return 403 and skip the legacy callback. Commit the change,
descendant effects, checkpoint and replay receipt together.

Load an [`ItemSnapshot`](src/eas_air_filter_adapter.rs) for the authorized
collection and checkpoint. Include live targets, case-sensitive Add receipts
and one ordered change per affected ID. Key zero requires an empty delta.
Only an authorized Delete or SoftDelete can identify an absent item. A client
Change, Delete or SoftDelete against it receives status 8 (ObjectNotFound)
and leaves the server tombstone in the outgoing stream. Unknown and foreign
IDs fail the request with HTTP 403. A server win returns status 7 and sends
the winning change even outside the time filter.

Validate server fields before filtering. Mail uses received time from the
inclusive cutoff through snapshot time. A supplied DateReceived must match.
A nullable mail Subject can be absent, an empty tag or empty inline text.
A client mail Add requires a nonblank Subject. Calendar uses event end strictly
after the cutoff. Contacts and tombstones need no date filter.

For pre-rendered Sync bodies and ItemOperations Fetch, apply the selected
[body preference](../http-wire/DOX.md#activesync-mail-search-and-ping)
per item. `AllOrNone` forbids a nonempty truncated prefix even without a
size estimate or explicit cap. Check successful `AllOrNone` Fetch results by
position and both IDs, including repeated targets. A malformed rendition
withholds the reply and prevents Sync writes and key advancement.

Keep loads and ID reservations free of side effects. At commit, recheck grants
and compare the expected high-water mark. Atomically persist the next
`SyncState`, winning `ItemCommit` mutations, Add receipts and pending changes.
`ItemCommit::pending` contains indices into that snapshot. For a continuation,
reload only those entries in order with the original options and time, including
any server wins deferred by WindowSize. Return false on failure or an unknown
commit outcome to withhold the response and successor key.

## ActiveSync partnerships (#1559)

The host authenticates the device and selects its enrollment independently of
the query. [`EasDispatchService::handle`](src/eas_dispatch.rs) requires POST
`DeviceId` to match that binding. The legacy [`EasHandler::handle`](src/eas_handler.rs)
uses an exclusive host-supplied snapshot and refuses requests with `DeviceId`.

For durable enrollments, `PartnershipStore::current` returns the live `Binding`
and a `Checkpoint` containing partnership state, the last issued policy key
and the wipe delivery flag. `Device::load` checks the binding, restores the
negotiation and evaluates current evidence. Never fall back to `Device::new`
for a missing or revoked row. Invalidate cached devices on policy replacement
and preserve the key issuance floor and wipe state.

The dispatcher calls `Device::persist` before returning a response, including
on policy denial or a retry-limit wipe. Call it after trusted policy changes,
administrative wipes and wipe completion too. `PartnershipStore::commit` must
recheck the live grant and policy and atomically compare the full binding and
previous checkpoint before replacing the row. Return false on conflict or
uncertain outcome. Discard the device after commit failure, failed read adapter
activation or response encoding failure. The latter two leave the previous
checkpoint intact. Serialize mailbox effects and response publication with
revocation.

Provision rejects duplicate or malformed `X-MS-PolicyKey` headers. Only an
active partnership checks a supplied nonzero header against the current key.
During renewal the header may still carry the previous key. The WBXML
acknowledgement must carry the temporary key. A [pending wipe](../http-wire/DOX.md#activesync-remote-wipe)
blocks Ping and Sync with HTTP 403. Provision delivers the directive and
accepts a successful acknowledgement only after committed delivery.
The [unmounted PostgreSQL command](../../bins/setjoind/DOX.md#exchange-postgresql-fixtures)
has separate rules for declined offers and administrative replacement.

### ActiveSync mail, Ping and Search (#1561)

The [dispatcher](src/eas_dispatch.rs) passes SmartReply and SmartForward to
[`EasSmartReplyAdapter`](src/eas_smart_reply_adapter.rs). Supply a fresh
`Session::send_grant` for the authenticated mailbox and sender. Dispatch
replaces any incoming `SendGrant` extension with the session grant. A missing
grant still permits device policy and remote wipe processing. The dispatcher
uses the [command adapter](src/eas_command_adapter.rs) for opaque SendMail
and GAL Search, and [EasHandler](src/eas_handler.rs) for host-managed Ping.
The opaque SendMail callback must authorize the sender and submission.

When invoking `EasSmartReplyAdapter` directly, supply the following request
extensions from the live partnership. Missing authority returns HTTP 403
before the adapter reads the command body.

- **SendMail, SmartReply and SmartForward** require `SendGrant::authorize`
  with a sealed mailbox principal, nonzero generation, positive tenant and
  matching actor and mailbox. Owner and SendAs qualify. FullAccess, Read or
  SendOnBehalf alone do not. Both SendMail paths check physical folds before
  validating logical fields. Allow tabs only in continuation indentation.
  Only Subject accepts encoded words. Validate placement, charset and decoded
  text. Reject malformed words, embedded tabs, bidi controls and U+FFFE/U+FFFF.
  Parse Content-Type with the MIME parser. The command adapter submits the
  original opaque bytes, including folds and binary bodies. The smart adapter
  requires UTF-8 MIME, binds From, keeps Bcc only in the SMTP envelope and
  skips source lookup for SendMail. Recheck authority and commit the
  submission and device/mailbox ClientId receipt together. An identical
  committed retry also returns an empty HTTP 200.
- **Ping** requires an owner-bound `PingSubscription` with authorized folder
  watches starting at the device's last observed state. Allow 60–3540 seconds
  and at most 100 entries before deduplication. Report changed folders or
  heartbeat expiry. Signal revocation independently of the partnership lock.
  Sending `false` leaves Ping active. Sending `true` or closing the revocation
  channel denies the request. Never reset a revoked subscription.
- **Mailbox Search** requires `Arc<dyn MailboxSearch>`. Bind literal terms,
  tenant and mailbox in the lookup and check live collection access. Every
  alternative must constrain the search by text. Return ordered matches up
  to the 101st row. The adapter rejects overflow above 100 with HTTP 503
  and checks row scope and collection access before counting and paging.

See the [wire limits](../http-wire/DOX.md#activesync-mail-search-and-ping).
The adapter and dispatch unit tests cover command handling. The
[`setjoind` library tests](../../bins/setjoind/tests/exchange_service_host.rs)
exercise `SendGrant::authorize` with sealed owner and delegate principals.

### ActiveSync secondary commands (#1562)

The [Settings and command adapter](src/eas_oof_settings_adapter.rs) binds
`MailboxGrant` to the authenticated tenant, user and represented mailbox.
Resolve the grant from live server state. Reject revoked grants and require
owner authority exactly when the stored owner ID matches the actor.
An ownerless shared mailbox has `owner_user_id: None`.

The [dispatcher](src/eas_dispatch.rs) calls
`EasOofSettingsAdapter::handle_scoped` for Settings. Supply the tenant's
`Mailbox::max_external` ceiling. The adapter calls `Mailbox::settings_grant`
before and after execution. The defaults deny access and disable external
replies. Both OOF Get and Set enforce the ceiling. Grant or audience denial
returns an empty 403. Missing or invalid store results under a valid grant
return 503. Serialize policy changes and revocation with the operation and
publish Set success only after a known commit.

Use `execute_command` inside the host's `Mailbox::command` callback for
MeetingResponse and SendMail. For direct WBXML requests, `handle_command`
checks device policy, decodes the command and returns 403 on authorization
failure. MeetingResponse requires an owning user. Only that owner or a
delegate with explicit `ManageCalendar` authority can respond.
Resolve the exact pending attendee copy and recheck the grant and owner
before consuming it. In `handle_command`, a failed writer returns 503.
An answered copy returns 403 without a second write.

SendMail requires owner or `SendAs` authority even on retries. V025 excludes
`FullAccess` alone. Pass the authenticated actor unchanged to the sender and
commit the exact ClientId receipt with the submission.

For each chunk and retry, [`EasAttachmentFetchAdapter::handle_scoped`](src/eas_attachment_fetch_adapter.rs)
binds the issued reference to a message, checks current read access before
resolving metadata and verifies the same grant after the read. Missing or
revoked access returns an empty 404. Keep the host's revocation lock through
publication. See the [wire limits](../http-wire/DOX.md#activesync-secondary-commands-1562).

## Request and error contracts (#760)

`RequestContext::problem` passes the listener scheme and request ID to the
[shared HTTP builder](../http-wire/DOX.md). Use the instance and reducer
variants for errors with a public resource path or a business error code.
Do not expose raw database messages. Preserve the method list, authentication
challenge and operation ID where required. Validate complete JSON and request
text before mutation and propagate all row, decode and transaction failures.

Use the [bounded body reader](../http-wire/DOX.md#input) for complete
request bodies. Keep the route's own error response. For example, a
broken Drive chunk returns 500 and an oversized chunk returns 413.
The [static file responder](src/catchall/static_file.rs) selects the
representation and evaluates its validators before using the
[shared range parser](../http-wire/DOX.md#responses).

## PdfSet Phase A (#1533)

[`PdfSetAdapter`](src/pdfset_sidecar.rs) defaults to `Disabled` (503 on direct
calls). The [optional gateway mount](../../bins/setjoind/DOX.md#optional-http-services)
returns 404 while OFF. Require a verified member with the `pdf` entitlement and a
fresh Drive read grant. Reject guests, agent grants and impersonated sessions.
The tenant, actor, generation, space, node, version and source SHA-256 must
match. Cancel on revocation or disconnect.

Before rollout, admit `pdf` in both `check_user_app_entitlement` and
`user_app_entitlements_app_check` and implement the HTTP operations for page
rotation, reordering and combining PDFs.

The contract accepts `POST /pdfset/{space}/{node}/{version}` with a single
JSON object up to 4 KiB. After authorization and path checks, other methods
return 405 Method Not Allowed with `Allow: POST`. Use `Error::into_response`
to preserve this header. The host supplies the PDFs (up to 64 MiB each).
Apply [P01](../mime/DOX.md#pdfset-admission-p01) to both source and candidate.
Rejected inputs cannot reach the engine. Signed PDFs, including plaintext
opened by the [Drive envelope slot](../domains/drive/DOX.md#pdfset-envelopes-1532),
stay read-only even when the byte scan finds no signature marker.

- `op=render` requires a one-based `page` within the document and at most
  10,000, `dpi` from 36 through 600 and `width` and `height` from 1 through
  4,096. Check both returned dimensions and the RGBA8 byte count. Swapped
  unequal dimensions give `SidecarFailed` (502) even at the same byte count.
  Return `application/octet-stream` with `Cache-Control: private, no-store`
  and `X-Content-Type-Options: nosniff`. On retry after a blank page or a
  failed render, verify the requested page’s exact pixels.
- `op=save_redacted_copy` requires a copy grant, editable inputs and the
  lowercase hex `copy_sha256` of the server-staged candidate. Require a
  successful `audit` of those exact bytes with a matching digest, true burn,
  zero faux redactions and zero recoverable text. The current
  [CLI count alone](../domains/office/DOX.md#pdfset-sidecar-p01) cannot pass.
  Recheck the grant, binding and protections at publication. The adapter
  only releases a candidate for creation and never replaces or deletes a version.

The host supplies the isolated runner with a pinned executable, cleared
environment, private workspace and no network. Use the supplied argument
vector directly. Bound output during capture, enforce the shared five-second
deadline and kill and reap on future drop. Module tests use a fake runner.
No live CLI, route or durable write is installed here.

## JMAP calendar delivery

Before upload, [the adapter](src/jmap/imip.rs) requires the verified actor to
own the sender identity or hold `send_as` on its primary mailbox (V025).
It passes revision identifiers to the [queue reducer](../../../sql/reducers/calendar_enqueue_imip.sql)
under a fresh user transaction. The verified actor mailbox scopes the queue
lookup. A downgraded shared writer cannot enqueue. Errors log the rejection category and SQLSTATE when available.
Agent Access keeps its existing queue path. Booking mail is separate.
