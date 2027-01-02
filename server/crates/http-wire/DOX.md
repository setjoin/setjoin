# HTTP wire representations

## Exchange gateway dispatch (#1550, #1551)

The [classifier](src/exchange_gateway_dispatch_codec.rs) matches raw paths.
Dispatch requires a live service grant matching the authenticated actor, tenant,
company, mailbox and generation. It checks the EWS SOAP operation, modern
ActiveSync command and WBXML root, or exact OAB publication name. The host
owns protocol enablement, HTTP headers, field decoding and final authorization.

For incremental OAB refresh, [`VerifiedManifest::plan`](src/oab_manifest_verifier.rs)
checks that the decoded cache length matches the saved revision size.
Both the planner and [`Manifest::next_patch`](src/oab_binpatch.rs) require
12 bytes to 128 MiB inclusive. If the manifest retains the Diff that produced
the cached revision, its uncompressed size must also match. The planner
returns `FallbackToFullOab` on a size mismatch. Scope mismatches and sequence
rollbacks remain errors.

## EWS SOAP dispatch

The [operation table](src/ews_dispatch.rs) owns all SOAP Body names, aliases,
response stems and adapter routes (#1551). The [framing reader](src/ews_soap.rs)
resolves namespaces and checks the entire document before classifying a single
messages child. Mailbox dispatch limits input to 1 MiB and 16 levels including
empty tags, and refuses identity overrides. Only the separate impersonation
profile can authorize impersonation headers. Field decoding and target
authorization remain with the selected codec and host.

`GetItemBatch` decodes a complete `IdOnly` request with 1–100 IDs. Preserve
order and repetitions. Each success returns an `Item` or `Message` with the
requested ID and any supplied ChangeKey. Only a keyed request can receive
`ErrorInvalidChangeKey`. Missing and denied items have no payload. See the
[dispatcher](../http-adapters/DOX.md#exchange-requests) for host selection.

For `GetUserOofSettings`, `SetUserOofSettings` and their `Request` aliases,
the [OOF decoder](src/ews_oof_settings.rs) and classifier check immediate
SOAP 1.1 Header children by expanded name.
Only a valid `t:RequestServerVersion` can be mandatory for this recipient
(no actor or the SOAP `next` actor). Optional and other-actor extensions
may be ignored. Reject misqualified controls, malformed actors and
`mustUnderstand` values outside the literal `0` and `1`.
Validate every supplied actor before ignoring a block, including optional
blocks. Actors are absolute ASCII URIs without fragments or user information.
HTTP and HTTPS require a nonempty authority. Accept bracketed IPv6 literals
and optional decimal ports from 1 through 65535. Preserve URNs and valid
percent escapes in paths and queries. Reject malformed escapes, controls
and backslashes. Compare the literal actor without URL repair or network access.

OOF timestamps use UTC with a trailing `Z` and up to nine fractional digits.
`Duration::utc_midnight_dates` returns the start and exclusive end dates only
for increasing intervals between exact UTC midnights. Zero fractions are valid.

[GetStreamingEvents](src/ews_streaming_notify.rs) accepts 1–100 distinct
subscription IDs in 16 KiB and a 1–30 minute timeout capped by lease expiry.
`enqueue_batch` stages the whole page with strictly increasing watermarks.
Invalid input preserves the queue. Overflow replaces it with one missed-event
notification through the latest accepted watermark. Recheck the original
connection and deadline [after asynchronous authorization](../http-adapters/DOX.md#ews-streaming-delivery).

## ActiveSync mail, Search and Ping

[`DeviceState::sync_commands`](src/eas_sync.rs) validates live targets and Add
receipts. The [enrolled Sync adapter](../http-adapters/DOX.md#activesync-folder-and-item-synchronization-1560)
uses `ApplicationData::validate` for Changes against authorized tombstones
before returning per-item status 8. Keep tombstones out of the live ID set.

[ComposeMail](src/eas_meeting_response.rs) checks single-line logical headers
with at most one Subject after any address fields. The MIME limit is 16 MiB
within the WBXML transport limit. Allow 32 KiB of CRLF headers including the
blank line and 998 bytes per line. [SendMail adapters](../http-adapters/DOX.md#activesync-mail-ping-and-search-1561)
validate physical folds before unfolding. Validate each value before serialization.

The [smart mail adapter](../http-adapters/src/eas_smart_reply_adapter.rs)
loads the exact authorized tenant, user, mailbox, folder and item snapshot.
Supply the [composer](src/eas_smart_reply_mime.rs) with decoded text and
every original transfer-encoded MIME part in order, excluding the parent
boundary and its CRLF. For partial SmartForward, confirm an empty list
explicitly. Forward only leaf parts with an unambiguous media type when
specified. Reject `multipart/*`, `message/*`, bidi controls and U+FFFE/U+FFFF
in part headers. Allowed transfer encodings are `7bit` (ASCII body only),
`8bit`, `quoted-printable` and `base64`. When forwarding attachments, reject
the outer boundary token anywhere in the assembled text or a stored part,
ignoring ASCII case. Missing parts, unsupported entities, boundary collisions
and overflow fail the send. The 1 MiB body budget includes multipart framing
and up to 100 parts. SmartReply omits the quote for known empty text.
A partial forward needs text or parts. Unknown text fails both partial
commands. Explicit ReplaceMime still requires the owned source and a
complete client message with matching From. The client profile accepts
single-part UTF-8 plain text.

[Search](src/eas_search.rs) accepts one store. Directory-only callers use
`decode` with a current GAL grant. The [device guard](../domains/devices/src/eas_search_query_cap_guard.rs)
passes the authenticated tenant and mailbox to `decode_scoped` and requires
matching local GAL policy and grant. DocumentLibrary has a separate
`decode_document` path and requires live LinkId authorization before lookup.
Bind literal terms and both ownership predicates in the lookup.
Mailbox CollectionId is an opaque Sync ID, so
punctuation rejected in FreeText remains literal there. Charge repeated string
table references each time. Recheck row scope before counting and paging.
Requests allow 8192 bytes, 1024 resolved query bytes,
32 whitespace-separated terms, 64 nodes, depth 8 and inclusive Range 0–99.
Preserve match order and opaque IDs. Report the actual returned `Range` and
the full visible `Total`. An empty page keeps `Total`, emits an empty `Result`
and omits `Range`.

[Body preferences](src/eas_activesync_air_filter.rs) retain `AllOrNone`
independently of `TruncationSize`. Check each selected rendition against
both its cap and the transfer budget. An oversized complete rendition sends
zero bytes with truncation indicated. If a body fits a fresh page but
exceeds the remaining space, defer it intact. Cut ordinary text prefixes
at a UTF-8 boundary.

[EasHandler::ping](../http-adapters/src/eas_handler.rs) calls
[DeviceState::ping](src/eas_sync.rs) before dispatching a Direct Push wait.
The inclusive limits are 60 and 3540 seconds. Out-of-range intervals return
Ping status 5 and the nearest bound. See `ping_reports_the_nearest_boundary`
and `ping_returns_retry_interval_or_delegates_wait`.

## Autodiscover

POX, SOAP and v2 requests share the SMTP mailbox validator.
[`same_mailbox`](src/autodiscover.rs) compares local parts exactly and ignores
ASCII case only in the DNS domain. Both v2 address forms preserve literal
and percent-encoded plus signs. [`parse_v2_target`](src/autodiscover_conformance.rs)
decodes an untrusted address for directory resolution. Use `parse_v2_request`
to bind it directly to a verified mailbox. The offline transcript verifier
applies additional host and public address checks to network destinations.

`build_pox_response_for` accepts the host's `PublishedProtocols`. EWS controls
both `ASUrl` and `EwsUrl`. If neither EWS nor OAB is published, omit the
EXCH and EXPR blocks. MAPI/HTTP has its own independent block. The complete
escaped document must fit in 16 KiB.

## Windows Classic Outlook

The [A09 comparison](src/outlook_ltsc_interop/rehearsal.rs) (#980) checks
supplied observations for distinct reference and candidate copies using the
same sample, settings and operation sequence. The [preflight](src/outlook_ltsc_interop.rs)
pins LTSC 2024 build `16.0.17932` and Exchange SE `15.2.1748.39`. Bind each
copy to its own authenticated account, store and negotiated methods.

For `matches_fresh_script`, both copies need a fresh profile, native MAPI/HTTP,
Autodiscover, EMSMDB logon and NSPI lookup. Count exactly one submission and
one self-delivery across retries. Fetch the delivered message on a verified
cache miss and match its body digest and length. Bind every route to the
active copy and profile. Source relay, proxy, EWS-only, IMAP or cached
fallback fails that step. An unobserved route cannot pass.

Grade an existing profile separately (#11, #1058). Record preservation,
administrator adjustment or rebuild independently of OST reuse. Incremental
reuse needs the same OST and completed delta sync. A full download takes
precedence even if the OST ID survived. The [synthetic tests](tests/ext_a09_classic_autodiscover_e2e.rs)
exercise neither a native client nor a live server. The customer build,
channel, source CU, authentication and original profile and cache still need
an authorized Windows run. This remains `needs-info` and supplies no
[Mac evidence](../domains/mailboxes/DOX.md#outlook-for-mac-continuity-14).

## MAPI Execute

[`SessionScope::to_owned_scope`](src/mapi_session_engine.rs) copies the
original connection identity, including both native session IDs, the mailbox
ID, DN and GUID, and the [directory](src/mapi_nspi.rs) tenant, address book
policy segment and optional principal. `OwnedSessionScope::as_scope` borrows
that snapshot. Compare it with the independently authenticated scope on
each call. Matching identities grant no access by themselves.

[`split_rgb`](src/mapi_rop.rs) checks one plain, final RPC block, its
`RopSize`, and the handle table's alignment and length. It returns the
borrowed ROP list and raw handles. The caller must decode the entire list
and verify each nonempty handle against the session before dispatch.

[`RopChain`](src/mapi_rop_bounds.rs) binds the original RgbIn and MaxRopOut
to the final RgbOut. Match one ordered response per non-Release ROP and
the exact handle-table width. Release emits no record. A failed producer
or ghosted folder supplies no local handle. Only the [retained path](../http-adapters/DOX.md#mapi-store-ics-and-directory-admission-1555-1557-1558)
can prove an incoming logon's children from the full session tables,
including objects absent from RgbIn.

The [ROP codec](src/mapi_rop_codec.rs) reads and writes `PtypInteger64`
(`0x0014`) as eight little-endian bytes. The [table](src/mapi_emsmdb_rop_table.rs)
uses signed `i64` order for sorting and comparisons. A single present value
in an unflagged row takes nine bytes including the row flag. Folder and
message IDs retain all 64 bits. An ID alone grants no access.

## MAPI ICS checkpoints

[SyncState](src/mapi_ics_sync_state.rs) (#1557) accepts an ICS2 checkpoint
only when it matches the host's saved floor for the authorized
tenant, mailbox and folder. Missing, damaged and mailbox-only ICS1 bytes
require an explicit reset. Keep the saved state until recovery succeeds.
CnsetSeen grows by at least one change and retains all earlier intervals.
IDs leaving IdsetGiven enter the retired set until they return. These two
sets share a limit of 512 ranges and 1,048,576 IDs. CnsetSeen has a separate
512-range limit. `SyncState::validate_ost` checks offline keys and membership
against the pre-upload snapshot, which may equal the floor. Only the committed
successor includes the upload's new change numbers and retired IDs.
Each OST batch may contain only one operation per message
(replica GUID and counter). A repeated ID raises `DuplicateMessageId` and
leaves the checkpoint unchanged. The [adapter](../http-adapters/DOX.md#mapi-ics-admission)
returns 409 for this conflict and withholds the successor.

## ActiveSync remote wipe

The [session engine](src/eas_session_engine.rs) accepts administrative wipes
for active, quarantined and blocked partnerships. During policy negotiation,
an administrative wipe requires a previous activation. Preserve that history
across policy replacements. A pending wipe blocks Sync and SendMail even with
the previous policy key. Provision delivers the directive and accepts its
acknowledgement. Repeated requests cannot restart a pending, acknowledged or
completed wipe.

## Errors and JSON output

The shared `problem::Problem` builder wraps [Edge `ProblemDetails`](../edge-contract/DOX.md).
Use `response::status_problem` for a status-only error. It emits
`application/problem+json` with `type` set to `about:blank`, the HTTP status,
a canonical title, public detail and an empty instance. Use `instance_problem`
for a request path or `render_problem` for a typed or translated problem.
The reducer adapter retains typed business codes. Preserve optional
`remediation`, `remediation_tou_id`, `holderId` and `retryable`, including
explicit false. On an unknown commit, `unknown_outcome` and `unknown_commit`
return HTTP 503 with the request ID. Only `unknown_effect` adds
`X-Operation-ID` for a durable effect with an authorized lookup.
Never project database messages, hints, tokens or private input into error text.

A typed response may flatten the shared problem into a fixed extension
schema. Keep the standard fields intact. The [conditional access preview](../domains/conditional-access/DOX.md)
adds impact counts and users to the promotion conflict for Webmail.

JMAP request errors carry their registered URN, status and optional detail.
Method errors, OAuth, DAV and other protocols retain their own formats.
Challenge, Allow and retry headers survive body replacement. Replacing a
body always uses fixed-length framing.

Use `json_string` for UTF-8 JSON strings and `json_line` for a JSON value.
`json_text_line` appends one LF to rendered JSON, preserving existing bytes,
field order and numeric spelling. Reserve the HTML and template escapers
for HTML. `xml_escape` preserves tabs and line breaks with numeric references
and replaces characters excluded by XML 1.0 with U+FFFD. See the
[escaping tests](tests/escaping.rs).

## Input

`input::read_body` counts only data frames, checks the cumulative length
before copying and skips trailers. It returns 400 on transport failure
and 413 on overflow. Adapters map these to each route's public error
contract, including [device requests](../admin-adapters/DOX.md#mam-routes).
`read_bounded_json` distinguishes invalid, trailing and oversized input.
`read_json_body` combines those errors for handlers with one refusal.
`read_json_object` and `Object<T>` require named fields. Use `Vec<Object<T>>`
for lists of objects so a positional array cannot stand in for a row.
Both read through the document end and fail on transport errors.
HTTP re-exports the [shared decoder](../contracts/DOX.md#json-documents-760). `parse_json`
and `json_text` reject malformed UTF-8, unpaired surrogate escapes, repeated
decoded keys and trailing values anywhere in the document. `Fields` keeps
the order and raw values of an object. Match property names exactly. Optional
extensions are endpoint-specific. `compact_json` validates the document before
stripping whitespace outside strings. `compact_jsonb` skips validation and
requires already valid PostgreSQL JSONB text. Both preserve numeric spelling
and strings. `input::time` uses the strict RFC 3339 parser in the contracts crate.
It requires two-digit hours, a decimal point for fractional seconds and a
valid offset. PostgreSQL binds truncate to whole microseconds after validation.
The optional `multipart` feature validates the boundary and entire body limit.

`query` preserves repeated pairs in order and reports decoding errors.
`valid_url_text` checks percent escapes and UTF-8 before dispatch. `segment`
splits before decoding. `segment_path` strips an exact `/api` mount for logging
and Problem instances. A path plus sign stays literal. Byte-oriented helpers
preserve opaque octets. The [Edge router](../edge-contract/DOX.md) owns the
shared percent decoder.

### ActiveSync secondary commands (#1562)

The [command adapter](../http-adapters/src/eas_command_adapter.rs) accepts
proposed times only under EAS 16.1. [`MeetingResponse`](src/eas_meeting_response.rs)
allows them only on Tentative replies and requires both UTC times with start
before end. Success includes `CalendarId` for Accept and Tentative and omits
it for Decline.

ItemOperations and GetAttachment accept only opaque ASCII references matching
`[A-Za-z0-9_-]+`. Once both endpoints pass validation, a span exceeding the
wire transfer limit fails before lookup with `TransferTooLarge`.
Use [`MailboxAccess::allows`](src/eas_attachment_fetch.rs) before resolving
attachment metadata. `FetchRequest::plan_for` checks the same permission
and binds the resolved tenant and mailbox. The [scoped adapter](../http-adapters/DOX.md#activesync-secondary-commands-1562)
rechecks the live grant before publishing bytes.
See [device admission](../domains/devices/DOX.md#activesync-attachment-admission-1562).

Settings rejects controls, line and paragraph separators, U+FFFE, U+FFFF,
and bidirectional formatting characters U+202A–U+202E and U+2066–U+2069
in every DeviceInformation field.

## Responses

Gateway response builders apply the listener security headers, request ID and cache policy. On HTTP/1, GET responses up to 2048 bytes carry Content-Length and larger responses use chunked transfer. HEAD responses suppress the body. The separate replacement-body helper keeps fixed-length framing.

For strict browser routes, call [`security_headers::guarded_headers`](src/security_headers.rs)
under `wire` before dispatch. Supply the authenticated live scope, trusted listener
scheme and independently configured HTTPS origin. The policy and optional cookie
issuer must match the same positive tenant ID, owner ID and generation. Deny on
any error. This opt-in guard leaves existing routes unchanged.

Use the [DNS name profile](src/autodiscover.rs) and a canonical port (default 443).
Host or URI authority must be present and all supplied authorities must match.
Require a single Origin or Referer and check both when present. Only Referer
allows paths and queries (8192 bytes total). If present, Sec-Fetch-Site must
be `same-origin`.

Start the response with the returned listener headers, including CSP
`frame-ancestors 'none'` and `nosniff`. Never append unchecked cookies.
The optional `__Host-` cookie has a nonempty name suffix and value drawn from
ASCII letters, digits and `-._~`. Its 4096-byte limit includes the fixed
`Path=/; Secure; HttpOnly; SameSite=Strict` attributes. Reject any Domain.
See the [boundary tests](src/security_headers/tests.rs).

The `wire` feature exports `range::{preconditions, parse_ranges}`. Callers check
authority and set representation validators before evaluating a request.
`parse_ranges` returns offset and length pairs. Malformed ranges yield
`Err(false)` and a disjoint set yields `Err(true)`. A satisfiable member
keeps the set usable. [JMAP downloads](../domains/jmap/DOX.md#discovery-and-http-peripherals-316)
and [static files](../domains/static/DOX.md#webmail-representations-and-catch-all-416)
apply their own validators before the [shared parser](tests/range.rs).
`preconditions` requires strong entity tags for If-Range. The query-only
build keeps HTTP and date dependencies optional.

The optional `artifact` feature shares a bounded response producer between
mail exports, ZIP downloads and compliance exports. A complete prefix through
2 KiB stays buffered. Larger responses stream with backpressure. HEAD drains
the producer and suppresses an overflowing body. Dropping a consumer cancels
the producer and releases its snapshot and socket.

## Controlled NSPI and PING helpers (P05)

`mapi_http::validate_ping_headers` accepts case-sensitive `X-RequestType: PING`
with the standard singleton MAPI/HTTP headers while leaving `RequestType` and
`MailboxRequestType` unchanged. `mapi_http::format_expiration_info` clamps
remaining milliseconds to `0..=MAX_PING_EXPIRATION_MS` (`900_000`).
`mapi_nspi::OwnedSessionHandle` wraps `OwnedSessionContext` to preserve `phase`
and `pending` across async `.await` boundaries without `unsafe`.
