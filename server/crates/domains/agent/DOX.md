# `setjoin-agent` (`server/crates/domains/agent`)

Domain crate owning the **Agent Access Door** business logic (`#719`, `#720`, `#721`, `#722`, `#723`, `#724`, `#725`, [ARCH-039](../../../../docs/adr/ARCH-039-agent-access-door.md)):
- Personal `AgentGrant` lifecycle (`grants.rs`): listing, step-up-gated creation (default `read`-only scopes, 30d default / 90d max / 14d idle expiry, SHA-256 hashed `sja_...` secret returned once), step-up-gated widening, immediate revocation, and metadata-only `agent_audit_log` listing under `UserPrincipal` (`ProtocolSurface::Http` ONLY).
- Pending out-of-band confirmation (`actions.rs`): `*:act` operations stage immutable canonical JSON payload snapshots + `payload_sha256` (`agent_pending_actions`, `< 10` concurrent pending per grant under `SELECT ... FOR UPDATE`, 15m default / 60m org max TTL) via `agent_pending_action_stage`. Status polling (`agent_action_status`, `GET /api/v1/agent/actions/{actionId}`) uses `AgentPrincipal`; personal pending-action queue listing (`GET /api/v1/agent/actions`, `list_user_pending_actions`) and human preview/decision (`GET`/`POST /api/v1/agent/confirm/{actionId}`) require `ProtocolSurface::Http` (`UserPrincipal` for listing/preview/reject; `MailboxPrincipal` with `SubmitCapability`/`MutateCapability`/`CalendarCapability` for mail/calendar approvals, with `mail_send` local-recipient fan-out executing on `WorkerPool` via `gateway` after `SubmitCapability` proof), single-use `pending -> executing` claim, live `PolicyGate` grant revalidation, savepoint-guarded terminal outcomes (`executed` / `awaiting_org_approval` / `failed`), and dual-layer audit attribution (`agent_audit_log` + `mailbox_audit_log` / `calendar` / `drive_audit_log` / `chat_audit_log` / `approval_requests`).
- SSRF-hardened CIMD client (`cimd.rs`): HTTPS-only URLs with path component, `Policy::none()`, `.no_proxy()`, `.pool_max_idle_per_host(0)`, dial-time `setjoin_authz::ssrf::blocked` DNS resolver (`PublicCimdDns`) blocking DNS rebinding, `application/json` + 64 KiB body + 5s timeout caps, strict `client_id` equality, and strict `redirect_uris` validation rejecting wildcards, fragments, `javascript:`, `data:`, and non-loopback `http://`.
- OAuth 2.1 + PKCE `S256` + RFC 8707 service (`oauth.rs`): mandatory `S256` PKCE, exact `<origin>/mcp` `resource` binding, allowlist/CIMD resolution, rejection of token passthrough and open DCR, single-use authorization code exchange (`oauth_client` grants), rotating refresh token families (reuse revokes entire family + bound grant), and 15-min ES256 access JWT minting via `AuthAuthority`.
- Untrusted-content framing & sanitization (`framing.rs`): metadata-first list caps (25 items/list), `{ untrusted_content: true, source, truncated, content }` body envelope stripping HTML/scripts/styles, executable attachments, Unicode bidi (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E–U+200F`), and zero-width chars (`U+200B–U+200D`, `U+FEFF`), capped at 64 KiB/item and 256 KiB/response on clean UTF-8 boundaries, S/MIME encrypted redaction, text MIME allowlisting, bounded UTF-8 chunk streaming, and `[EXTERNAL FEDERATED]` provenance framing.
- Delegated send finalization owns the Sent attachment copies. The agent records a mailbox-local Sent ID only when that mailbox retained a copy. See [V017](../../../../sql/DOX.md#delegated-send-v017).
- Mail (`mail.rs`): read-only `mail_search`, `mail_get_thread` (`mail:read` + `ReadCapability`), safe `write_local` tools `mail_upsert_draft` (`mail:write_local` + `CollaborateCapability`) and `mail_organize` (`mail:write_local` + `MutateCapability`, read/flag toggles, non-sensitive folder/tag updates, archive via `'location'` tag removal, snooze via `message_snooze`), and `mail:act` staging tools `mail_send` (`SubmitCapability`, canonical send / zero-drift `draft_id` snapshot) and `mail_trash` (move non-spam/non-quarantined message to Trash). Hard-excludes `Spam` (`location`) and `Quarantined` (`quarantine`) messages/tags, honors `grant.allow_delegated_mailboxes`, and attributes `mailbox_audit_log.details->>'agent_grant_id'`.
- Calendar (`calendar.rs`): `calendar_freebusy` omits unresolved or withheld entries and marks the response `truncated` for these, blank addresses, nonpositive IDs and incomplete batches. Only known results can have an empty interval array. Read-only `calendar_list`, `calendar_get`, `calendar_freebusy` (`calendar:read` + `CalendarCapability`), plus `calendar_propose_mutate` (`calendar:write_local` for own non-attendee creates/updates; escalates to `calendar:act` `ConfirmationRequired` staging for shared/delegated calendars, attendee invitations/mutations, or event deletion/cancellation).
- Drive (`drive.rs`): read-only `drive_search`, `drive_read_text` (`drive:read` + `DriveBlobReader`), safe `write_local` tool `drive_write_draft` (`drive:write_local` + `DriveBlobWriter`, 256 KiB cap, NUL/executable/MIME validation, chunk upload + `agent_drive_write_draft` calling `drive_node_create`/`drive_chunk_register*`/`drive_file_put_version`), and `drive:act` staging tools `drive_share` (space/folder sharing; `drive.share` org policy holds -> `awaiting_org_approval`) and `drive_delete` (`drive_node_trash` or already-trashed `drive_node_destroy`, immutable chat/meeting attachment guard). Hard-excludes `classification IN ('secure', 'gxp')`, `chat_channel_id IS NOT NULL` (`Chat-bound space`, `DES-009`), and `meeting_id IS NOT NULL` (`DES-009` §Extension) at both staging and approval re-evaluation, and attributes `drive_audit_log.after_state->>'agent_grant_id'` through `app.current_agent_grant_id` inside `drive_access_audit`.
- Chat (`chat.rs`): read-only `chat_list_channels`, `chat_read_messages` (`chat:read`: metadata-first channel list, framed message reads with 25 items / 64 KiB / 256 KiB caps, excluding `spam_quarantined`, honoring guest history floor) and `chat:act` staging tool `chat_post_message` (`post`, `edit`, `delete`, including `Federated DM` `federated_peer_domain IS NOT NULL` and `Federated room` `federated_room_id IS NOT NULL`, projecting `[EXTERNAL FEDERATED]` provenance markers into previews and writing `chat_audit_log` via `chat_access_audit` with `agent_grant_id`).
- Stateless Streamable HTTP MCP shell (`mcp.rs`) & REST `/api/v1/agent/{me,actions/*,mail/*,calendar/*,drive/*,chat/*}` (`ProtocolSurface::Agent` ONLY): `initialize`, `notifications/initialized`, `ping`, `tools/list` (with accurate `readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`), `tools/call` (returning JSON-RPC `-32042` URL-mode elicitation on `*:act` staging and polling via `agent_action_status`), recording metadata-only `agent_audit_log` rows for every read, `write_local`, and `*:act` call without message/event/file bodies or token secrets. Human decisions hit `/api/v1/agent/confirm/{actionId}` (`ProtocolSurface::Http` ONLY).
- Organization-wide Admin Portal governance & audit export (`admin.rs`, `#727`): `/api/admin/agent/{overview,feature,policy,clients,clients/revoke,grants,grants/{grantId}/revoke,audit,audit/export}` exposed exclusively on `ProtocolSurface::Http` (`AdminAgentRoute`) using `AdminRead`/`AdminSensitiveRead` (`audit_write(..., 'core')` before `BEGIN READ ONLY`)/`AdminWriteTx` (`ReducerWritesCoreAudit`) on `AdminWorkerPool`; enforces global-only RBAC for org feature/policy/allowlist changes, `admin_can_reach_perm` reach for user grant inspection/emergency revocation and `agent_audit_log` query/export (JSON & formula-escaped CSV via `setjoin_contracts::csv`), and `audit_policy` retention/`reason_required_areas`.
- Typed SQL contracts (`sql.rs`, `SQL_CONTRACTS`) registered in `verify-sql-contracts`.

## Agent request and error contracts

The [Agent HTTP adapter](../../admin-adapters/src/agent.rs) reads at most
1 MiB. REST commands follow the [Edge models](../../../../contracts/edge/modules/agent.tsp).
Use named objects with exact field names, including each address and attendee.
Optional fields may be null. Duplicate decoded names, invalid Unicode, trailing
JSON, malformed form escapes and repeated query filters fail before dispatch
to the command. Numeric filters must fit their declared integer types.

OAuth consent accepts the browser's camelCase names and the OAuth snake_case
names. Send each parameter once across both spellings. OAuth extensions and
MCP metadata remain open. MCP checks the complete JSON document and requires
a named object when `arguments` is supplied. Each tool accepts only its own
fields, once across snake_case, camelCase and shorthand aliases. Omit unused
arguments. Supplied values must match the tool type, including every array
member and each named address or attendee. Integer fields require JSON
integers within the target range. ID fields supporting decimal strings
also check the positive signed 64-bit range. Check pagination, list bounds
and enumerated choices before dispatch. Supplied timestamps, including
calendar aliases, must pass strict RFC 3339 parsing before handler entry. Invalid fields return a tool
`invalid_arguments` error. Non-object arguments return JSON-RPC `-32602`.

REST errors use the shared [HTTP problem response](../../http-wire/DOX.md).
Step-up challenges retain `required_factors`. Keep backend diagnostics out
of public errors. Ordinary grant, consent, stage, rejection and administrative
writes report an uncertain outcome without an operation ID. Keep the HTTP
request ID and the MCP JSON-RPC ID for correlation.

### Confirmation outcomes

The [claim reducer](../../../../sql/reducers/agent_pending_action_claim_and_execute.sql)
records one `agent` / `pending_action.execute` receipt in the same transaction
as the winning effect and its audit. `executed` and `awaiting_org_approval`
are distinct accepted states. A held request still needs organizational
approval. Early denial, conflict, expiry, cancellation and execution failure
leave no receipt. Decode the decision before committing on both app and worker
connections. On an uncertain accepted commit, HTTP 503 carries
`X-Operation-ID` derived from the canonical action UUID and the existing
`confirm-approve` operation salt.

Read the same action using the authenticated human preview or the original
agent grant. The [status reducer](../../../../sql/reducers/agent_pending_action_get.sql)
waits for an in-flight claim and checks current authority before returning
the committed status. The action remains authoritative after receipt pruning.
Only a still-pending action can be claimed again. Never automatically replay
an uncertain execution or treat a missing receipt as proof of rollback.

Verify with the `setjoin-agent` unit tests, the Agent route tests in
`setjoin-admin-adapters`, and `suite_misc` cases under `agent_access`,
`agent_admin_governance` and `agent_oauth21` against disposable PostgreSQL.

## Reply drafts

For `mail_upsert_draft`, omit `inReplyTo` (REST) or `in_reply_to` (MCP) to keep
the current reply. An empty string clears it. A local Email id or unique
Message-ID selects a new parent in the authorized mailbox. The reducer updates
the thread, wire header and internal id and timestamp together. An unresolved
edit clears the previous association.

Confirmation binds the wire reference, References and exact local parent in
the existing draft digest. Clients cannot supply the local key through the
draft fields. An unchanged plain draft staged before V322 can still be sent.
An older unbound reply requires fresh confirmation. See the
[SQL contract](../../../../sql/DOX.md#rule-attribution-and-rescue).

## Collaboration app and bot admission

The [Stage A gate](src/collab_bot_policy.rs) (#1168, G20) has no runtime
callers. Each tenant pins its app and bot installations and exact action
scopes. Deletion and external egress require a claimed human approval for
the same request. The dispatcher must resolve targets, costs and payload
digests and check live permissions before dispatch.

Serialize admission and admin revocation through one gate per tenant.
Successful admissions charge both rolling budgets. Revoking an installation
preserves its tenant charges. The tenant kill switch clears the allowlist.
Restore authority and unexpired charges after state loss or fail closed.
The module's unit tests cover these decisions without storage or transport.
## Monthly report resume (I02 Stage A, #1185)

The [checkpoint verifier](src/monthly_report_resume.rs) runs in memory with
no runtime wiring. Restore only trusted checkpoints. Supply the authenticated
tenant, YYYYMM and current snapshot SHA-256 on every resume and commit.
The verifier checks the sum of signed integer minor units against the approved
total before accepting a PDF digest. Retain the draft store across retries.
The full report key identifies one draft, and a conflicting PDF or total
leaves the existing draft untouched. The caller owns persistence. Rendering
and mail delivery are outside this module.

## Grant review evidence

[The classifier](src/recommendations.rs) evaluates one trusted in-memory snapshot
for [#770](https://github.com/setjoin/setjoin/issues/770). No runtime path calls it.
It has no grant update, storage, transport or authorization role. Use the entire
stored grant when reporting unused scopes. PolicyGate still computes the live
intersection on each request.

Supply complete audit and decision history covering the inclusive 14 days
through the observation time, with at most 4,096 input events before filtering
or deduplication. The caller must prove attribution and partition coverage.
A missing scope-addition time, truncated history, conflicting event IDs,
unknown scope, foreign row, newer scope addition or inactive grant suppresses
the whole result. Absolute and idle expiry follow the
[approval reducer](../../../../sql/reducers/agent_pending_action_claim_and_execute.sql).
Reject snapshots whose lifetime from creation to expiry exceeds the
[90-day ceiling](../../../../docs/adr/ARCH-039-agent-access-door.md), even by
one microsecond. Recent use and scope additions never restart that lifetime.
An identical repeated record counts once within its source.

Successful calls and calls requiring confirmation show use. Flag no unused
scopes when none of the stored scopes has observed use. Count confirmed
scope-specific BZ330 denials and human rejections separately, including known
scopes no longer granted. Counts confer no authority. The
[tests](src/recommendations/tests.rs) cover lifetime, tenant, ordering,
retry and completeness boundaries with fixed inputs.

The current audit table and grant projection lack the full attribution and
scope-change history this requires. Keep results off the agent surface.
Any future human HTTP view needs current authorization. Administrative reads
also need reach, sensitive-read and audit-policy checks. Narrowing would
require a versioned snapshot, a dedicated step-up and a reducer that rechecks
a nonempty strict subset at commit. No such path is enabled here.

## Security Invariants

1. Zero `AppPool`, `WorkerPool`, `ScopedExecutor`, `::mint`, or raw pool imports — all DB I/O runs through `TxFactory` with sealed `UserPrincipal` / `AgentPrincipal` / `MailboxPrincipal` (`ReadCapability` / `CollaborateCapability` / `SubmitCapability` / `MutateCapability` / `CalendarCapability`).
2. Zero cross-domain crate dependencies.
3. Grant minting, OAuth 2.1 authorization code issuance (`agent_oauth_authorize_issue`), and scope/delegation widening consume single-use `mfa_reauth_step_ups` proofs (`agent.grant.create` / `agent.grant.widen`) inside PL/pgSQL reducers `agent_grant_create`, `agent_oauth_authorize_issue`, and `agent_grant_widen`. Replaying a consumed OAuth auth code revokes the minted grant and refresh token family (`auth_code_replay`). Loopback IP literals (`127.0.0.1`, `[::1]`) match registered redirect URIs across ephemeral ports per RFC 8252 §7.3.
4. Schema/serializer naming convention: EdgeContract REST `/api/v1/agent/*` payloads use camelCase (`actionId`, `confirmUrl`, `expiresAt`), whereas `/mcp` JSON-RPC responses and `setjoin-agent --json` CLI output use snake_case (`action_id`, `confirm_url`, `expires_at`).
4. `AdminPrincipal` / `AdminReadTx` / `AdminWriteTx` are never reachable on `ProtocolSurface::Agent`.
5. `app.current_agent_grant_id` is an executor-owned GUC (`setjoin_pg::Preamble`) set strictly from `PolicyGate`-minted `AgentPrincipal` / agent-backed `MailboxPrincipal` and reset to `''` on all non-agent transactions so pooled connections never leak agent attribution.
