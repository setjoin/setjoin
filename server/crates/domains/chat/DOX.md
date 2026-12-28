# Chat (F12)

The Chat domain has no family-to-family dependencies. Rust HTTP adapters authenticate and dispatch. PostgreSQL reducers own data, audit, state and notification changes. Deployment gates and the bundled route inventory continue to govern admission.

## HTTP ownership

| Public path under `/api` | Owner | Live HTTP cases |
| --- | --- | --- |
| `/admin/chat-channels` and descendants | `crates/http-adapters/src/chat.rs` with this crate's administrative commands | [Six console routes](../../../tests/conformance/chat/CASES.md) |
| Channels, conversations, direct messages, federated rooms and channel-scoped sends, polls, reads and presence | `crates/http-adapters/src/chat_channels.rs` and `src/channels.rs` | [Channel routes](../../../tests/conformance/chat/CHANNELS.md) |
| Messages, reactions, saves, polls, search, schedules and preview images | `crates/http-adapters/src/chat_b.rs` and `src/members.rs` | [Member routes](../../../tests/conformance/chat-b/CASES.md) |

The three adapters serve specific registrations. Presence uses the shared WebSocket/SSE connection registry (#318/#319/#418). Translation runs in `crates/http-adapters/src/translate.rs` after Chat feature, entitlement and authentication checks. See [Static and Assist](../static/DOX.md) for provider behavior. The `members::translate_egress` call audits provider access.

The `suite_chat` integration target starts the real host on loopback with disposable PostgreSQL data. Its `chat_admin`, `chat_channels` and `chat_messages` tests compare HTTP status, headers, decoded values or original bytes and framing. Each step checks both principals' rows, an unchanged set of operation receipts, channel and admin audit chains, and ordered notifications. Tests exercise first and repeated requests separately. Object tests use a local HTTP peer that verifies each signed request.

The [DM export test](../../../bins/setjoind/tests/dm_dlp_export_e2e.rs) in
`suite_chat` mints principals from live PostgreSQL grants before checking
revision evidence, case authority, DLP and domain isolation. The
[in-memory DM tests](tests/dm_dlp_export_e2e.rs) cover retention and federation.

## Authority and transactions

Authenticate with shared authz. Actor identity comes from the verified user regardless of request body, path or query parameters. Resource IDs and participant IDs select targets. The request pool uses the constrained application role. End-user reads use scoped read-only transactions. Scoped writes use the real primary mailbox, the verified actor and `app.current_user_id`. Chat writes, including unfurl claims, cache writes and preview updates, leave operation receipts unchanged.

Guest proofs pass through the host's program and route checks (#188). When a guest has no mailbox, user-only scope uses zero for the reducer mailbox argument and sets no mailbox GUC. Conversation `attachmentsEnabled` is always false for guests. Membership checks and the guest admission rules still apply. The guest-domain tests include read and denied-create responses.

A lost COMMIT or acknowledgement returns HTTP 503 without an operation ID.
Never retry the body to infer success. Integration tests interrupt both
sides of COMMIT, verify durable state and send a different operation over a
fresh connection.

## Compliance console (#266)

The console checks current database grants after token verification. A signed admin claim alone grants no access. A denied caller receives 403 and a separate best-effort `console.denied` audit. A permitted administrator can act on another user's channels across membership and domain boundaries. Organization-wide reads and classification use the explicit worker credential. Hold and retention use the scoped application credential. Both executors bind the configured protected audit keys. No role switching occurs.

The console accepts closed JSON objects. Hold requires a boolean `on` and
allows an optional `reason`. Retention requires `retentionDays`, with an
explicit null to clear the override. Classification requires `classification`
set to `gxp`, positive integer `retentionDays` and `wormMode` set to
`governance` or `compliance`.

The worker calls [rust_chat_classify_channel](../../../../sql/reducers/rust_chat_classify_channel.sql)
once. Under the channel lock it checks the transition, verifies the enabled
actor's active `chat.compliance_manage` grant and locks the granting rows.
The retention and WORM preset, feature and federation checks, classification,
channel audit and attachment chunk retention share one transaction. A failure
rolls back the entire change. A revoked grant produces an audited 403.

These console routes leave mailbox state unchanged and emit no notifications.
Listing channels and reading the audit log issue independent best-effort core
audits. Verification emits none.

The console uses `setjoin_contracts::csv` for CSV. A chain-summary error preserves the CSV rows. The tests exercise integer limits, GxP retention floors, federation restrictions, rollback, query failures, broken chains, notarized heads, truncation and anchor verification. This adapter needs no S3 configuration.

## User channel scope (#267)

Commands with JSON bodies accept one whole UTF-8 document. The channel and member readers cap input at 1 MiB. Closed commands require exact field names and types. Unknown fields, duplicates, aliases, trailing values and unpaired UTF-16 escapes fail before the reducer. Edits take `body`, reactions take `emoji`, and votes take `optionId`. Sender identity fields are invalid in these commands. Message-send `payload` and `attachments` remain open JSON values. Keep their validated source text through the PostgreSQL JSONB boundary to preserve numeric precision. Message reads preserve large integers and literal HTML characters in JSON.

Invalid percent-encoded UTF-8 fails in the router. The adapters require a literal API mount. Classified business errors expose known Chat problem types and codes. Nested Drive errors use a generic surface and unknown SQL diagnostics stay private. Problem responses use the validated language tag where applicable. The send route distinguishes malformed input from an oversized body.

Conversation listing includes the live Drive capability. Channel roster, mention search, pins and read watermarks check membership. The Chat feature gate and unavailable preview ownership return an opaque 404. An application entitlement denial returns 403 and independently calls `audit_write` at routine tier with the authenticated actor and trusted peer IP. Audit policy controls suppression. Audit failure or an unknown outcome neither changes the denial nor triggers another attempt.

## Team channel membership (G05 Stage A, #1166)

[`channel_membership_policy`](src/channel_membership_policy.rs) evaluates one
team in memory. Supply a trusted channel catalog, active roster and authorized
private grants. Standard channels follow the roster. Team removal drops all
private grants and rejects removal of the last owner. For visibility and
access, `visible_channel` returns `None` for missing or hidden channels, even
for team owners. Stage A changes no live routes or persistence.
## Internal DM and group sends

[G07 Stage A](src/dm_group_send_policy.rs) (#1167) is an in-memory preflight.
Use the verified sender and current membership for the exact tenant and thread.
Direct messages check both users' blocks. Cross-tenant initiation and sends also
require both tenants' permission and a current grant for the ordered user pair.

Only `Decision::Send` permits a new write. Keep one retry window per sender
across sessions. It holds up to 4,096 IDs and rejects new IDs when full.
Retries recheck access and compare the body, mention IDs and attachment hashes
within the original tenant, thread, sender and client UUID. Admission does
not confirm a commit. This stage leaves HTTP and durable writes unchanged.

## DM and team recovery (#1192 and #1196)

[`dm_switch_recovery_fence`](src/dm_switch_recovery_fence.rs) checks one tenant,
mailbox, company and home organization in memory. Supply current private DM
approvals and exact participant mappings. External peers also require federation
approval. For a paused team target, compare the complete log since cutover with
recovered messages and the latest membership per user. Revocation wins ties.
Neither check grants access or writes data.

## Collaboration isolation (G01 and G18 Stage B, #1005 and #1189)

[`collaboration_guard`](src/collaboration_guard.rs) checks one channel in
memory. Load its owner, generation and active, entitled roster from trusted
state. Bind the verified actor to the actual resource and current membership
generation. On rejoin use a fresh generation and an exclusive history floor
at the join watermark. Return the same opaque denial for all failures.

Keep channels internal unless federation and the channel share are approved.
The allowlist names exact peer organizations within the owner's tenant.
Sharing text requires an explicit audience. Local publishers need
`PostAndShare`. A peer needs its own membership and can see only text shared
with its organization. Check each recipient again at delivery. Domain policy,
attachment checks and transactional reducer checks still apply independently.

Serialize dispatch with revocations. Close idle transports when their
`Session::eviction` receiver disconnects. Owner removal or dropping the guard
evicts everyone. Drop it before reloading even if the new snapshot fails.
This stage changes no routes, feature switches or persistent state.

## Channel history and case holds (G06/G21 Stage B, #1175 and #1153)

[`channel_history_guard`](src/channel_history_guard.rs) filters member rows by
original creation sequence and live session access. Only first admission
(generation one) can include an explicit grant for earlier history. On rejoin
rotate the membership generation and exclude the new join watermark and all
earlier rows. Filter references, summaries and replay sources before projection.

Keep one `CaseFence` per channel incarnation. Supply a fresh, authorized case
review for the verified operator in the owner's organization. Active or unknown
case holds block the preview. Retention never grants read access. The applying
transaction must recheck authority, versions and protections under lock.
This stage changes no live routes or durable state.

## History and synchronization

Bounded `/messages/since` checks the actor and membership before comparing
`seq` with the channel head in the same snapshot. A future cursor returns
HTTP 409 with `{"type":"cannotCalculateChanges"}` and no replay headers.
Read a fresh bounded `/messages` window before resuming. A cursor exactly at
the head returns an empty final page. Access denial remains HTTP 403.

The coordinator opts into bounded message replay with `limit` (1–64) and `maxBytes` (3–2097152) on `GET /api/chat/channels/{id}/messages/since`. The body contains an ascending prefix of visible rows. `X-Setjoin-Chat-More: 1` limits the cursor to the last returned row or the input cursor for an oversized first row. The final page carries the same-snapshot high-water mark, including guest-hidden changes. Supplying both budgets on the latest `/messages` list requests a newest-first root snapshot. Older roots outside that window remain available through ordinary history pagination. Unpaged callers retain their existing array and high-water response.

For `GET /api/chat/channels/{id}/changes?since=<seq>&limit=<n>`, `src/channels.rs::changes` calls `chat_changes_since($1,$2,$3,$4)` in a scoped read-only transaction (#553). A pruned cursor, future cursor or compliance purge `resync` sentinel raises `BZ011` and returns 409 with `{"type":"cannotCalculateChanges"}`. `BZ163` maps to 403. See `bins/setjoind/tests/chat_changes_retention.rs` and the channel HTTP cases. This is the 28th channel registration.

## Federation

Local direct messages can span local domains. Under the application role `POST /api/chat/dm/federated` returns 200 (#295). The `federation_dm_ensure` reducer allocates an ID and inserts with `OVERRIDING SYSTEM VALUE`, with a `unique_violation` fallback under forced RLS.

Bind, invite, remove and roster use the existing user-authorized federation reducers. SQL owns their `SECURITY DEFINER` execution. Bind takes the trimmed, lowercased `FEDERATION_LOCAL_DOMAIN` deployment setting and returns opaque 404 when unconfigured. HTTP tests compare room and member rows, peer cursors and committed outbox payloads alongside audit and notifications. Federation transport has a separate worker lifetime. Only committed local typing signals reach the detached, user-scoped federation typing producer (#347).

## URL send enrichment (#418)

`ChannelRoute` starts enrichment only after a confirmed send, using the verified actor and returned message ID (#418). Each successful send consumes the sender's 30-per-minute budget. The background task rechecks the sender's current Chat entitlement before consulting the cache or starting a fetch. [Push dispatch](../../worker-adapters/DOX.md#chat-delivery) checks each recipient separately. Disabled unfurl, an unsafe first URL or an exhausted window leaves the initial response unchanged. Only the first URL token is considered, with trailing punctuation trimmed. URL validation checks percent escapes in paths and fragments while preserving lenient query parsing (#295).

The shared HTTP client checks DNS answers and each redirect. It allows up to three redirects, 10 seconds per request and 15 seconds per page plus image. Decompressed page and image limits are 2 MiB and 5 MiB. Gzip streams through those limits. Image failure preserves text. Reducers enforce metadata bounds.

Lookup, claim, fetch, cache write and application have separate lifetimes.
After the image PUT, `blob_gc_register_and_reactivate` registers the image
metadata. Mark-and-sweep GC treats `chat_link_previews.image_blob_sha256`
as a live reference. Pending or error entries and lost claims trigger no
fetch or retry.

Preview ownership comes from a successful global preview-cache entry. Another Chat-capable member can read the same image. Every GET and HEAD fetches a fresh object through [Blobs](../blobs/DOX.md). Range is ignored. The adapter uses the stored content type and sandbox CSP. Responses up to 2 KiB advertise their length. Larger GETs are chunked and larger HEADs omit length and chunking. A missing or interrupted object after the cache check returns HTTP 500 with a problem response. No prefix is served as a complete image.

Han-script search dispatch uses `setjoin_contracts::han` (#291).

## Worker ownership (#268)

`chat-unfurl-reap` runs hourly without an immediate startup tick, even when enrichment is disabled. The task evicts previews older than 14 days. Existing triggers maintain blob references. The worker supervisor schedules this task independently from the cron catalog.

The catalog schedules `chat-chain-anchor` at 02:40 with a 120-second timeout and `chat-purge-expired` at 02:50 with a 300-second timeout. The callbacks in `crates/worker-adapters/src/chat_workers.rs` run `chat_chain_anchor()` and `chat_purge_run()` respectively. The reducers enforce the compliance toggle. Preserve the explicit `RUST_WORKERS_ON` settings, cron task locks and separate worker credentials. See the [worker contracts](../../../tests/conformance/chat-b/WORKERS.md).
