# ADR: ARCH-039 — Agent Access Door (MCP, CLI, `AgentGrant`, `PendingAgentAction`, and Dual-Layer Audit)

- **Status:** Accepted (Design / ADR-first gate for `#148`; implementation pending; feature default-OFF behind `feature.agent_access`)
- **Date:** 2026-12-01
- **Authority:** [setjoin/setjoin#148](https://github.com/setjoin/setjoin/issues/148); builds on [ARCH-005](ARCH-005-asymmetric-jwt-jwks.md), [ARCH-011](ARCH-011-repository-layout.md), [ARCH-035](ARCH-035-edge-tls-delegation-and-openapi-contract-strategy.md), [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), [ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), and [DES-009](DES-009-chat-bound-drive-space-governance.md).

## Context

Users increasingly connect AI assistants to their mail, calendar, drive, and chat. Without a governed access door inside Setjoin, users either paste sensitive content into external assistants or hand over raw account credentials and session cookies. At the same time, inbound email, calendar invites (`.ics`), shared Drive files/comments, and chat messages are untrusted external input that can carry indirect prompt-injection payloads. Giving an agent simultaneous access to private data, untrusted content, and autonomous external egress ("the Lethal Trifecta") turns ordinary message ingestion into an exfiltration and destructive-mutation risk.

With the Go-free rewrite (`ARCH-031`), `setjoind` modular monolith (`ARCH-037`), and `PolicyGate` + `ScopedTx` + unconditional `FORCE RLS` (`ARCH-038`) in place, Setjoin needs a clean-room, reducer-governed, default-OFF agent access architecture before any implementation begins.

## Decision

1. **Topology & Transports (`setjoind` `http` subsystem + cross-platform `setjoin-agent` CLI + `SKILL.md`):**
   - Implement one server-side agent task service in `server/crates/domains/agent` inside `setjoind`, mounted under the existing `http` subsystem as `ProtocolSurface::Agent` (no fifth subsystem) behind `PolicyGate` and `ScopedTx`.
   - Expose **Streamable HTTP MCP** at `/mcp` (stateless JSON-RPC `POST` with optional request-scoped SSE, strict `Origin` header validation returning `403` to prevent DNS rebinding, and `/.well-known/oauth-protected-resource` discovery per RFC 9728) and **OpenAPI 3.1 `EdgeContract` JSON endpoints** at `/api/v1/agent/*` (`ARCH-035`).
   - Ship a standalone, cross-platform thin end-user CLI binary **`setjoin-agent`** (separate from operator/DB-admin `mailctl`) in `clients/rust/` (`clients/Cargo.toml`) supporting `setjoin-agent <domain> <cmd> --json`, `setjoin-agent login`, and `setjoin-agent mcp-stdio` (a local `stdio` bridge to Streamable HTTP), packaged alongside a lean bundled `SKILL.md` (<500 lines with 1-level `references/`).

2. **Delegated Identity & `AgentGrant` (no impersonation, no open DCR):**
   - Every agent call executes under a first-class, single-user, revocable **`AgentGrant`** representing explicit **delegation** (`sub` = human user, `act` = `{ grant_id, client_id }` per RFC 8693), evaluated **live** via `PolicyGate` on every request. Effective rights are strictly bounded by `user_permissions ∩ grant_scopes ∩ org_policy`.
   - Support **OAuth 2.1 + PKCE (`S256`) + RFC 8707 Resource Indicators (`aud` binding)** with admin-approved clients or Client ID Metadata Documents (CIMD). **Open Dynamic Client Registration (DCR)** and **token passthrough** are forbidden.
   - OAuth 2.1 MCP access tokens are **15-minute ES256 JWTs** (`ARCH-005`) paired with rotating refresh tokens bound to the `AgentGrant`. CLI/headless automation uses revocable opaque personal tokens (`sja_...`) stored **SHA-256 hashed only** (shown once at creation) and rejected on all non-Agent surfaces.
   - Creating or widening an `AgentGrant` requires a fresh interactive human step-up session (including MFA if enabled) and is unreachable from `ProtocolSurface::Agent` (preventing self-escalation). Grants default to a **30-day TTL** (**90-day org max**) and **14-day idle expiry**.
   - Revoking an `AgentGrant`, disabling the user, or toggling `feature.agent_access` OFF immediately fails closed in `PolicyGate` and cancels all open `PendingAgentAction`s for that grant. `Guest account`s and cross-user service accounts are excluded in v1.

3. **v1 Domain Scope, 3-Tier Scopes & Sensitive-Domain Exclusions:**
   - v1 covers **Mail, Calendar, Drive, and Chat**. Org Admin (`AdminReadTx` / `AdminWriteTx`) is **completely unreachable** from `ProtocolSurface::Agent` by construction.
   - Use a per-domain 3-tier scope model:
     - `read`: search, list metadata, and read framed content.
     - `write_local`: non-egress mutations (mail drafts/tags/archive/snooze, own non-attendee calendar events, regular-space Drive drafts).
     - `act`: **always** `PendingAgentAction`-gated high-impact mutations (sending mail, deleting/trashing items, inviting/canceling shared calendar events, sharing/deleting Drive files, and posting/editing/deleting Chat messages).
   - Org policy sets maximum grantable scope ceilings (e.g., disabling `*:act` org-wide); new grants default to **`read`-only**.
   - **Hard exclusions in v1:** Drive spaces with `classification IN ('secure', 'gxp')`, Spam/Quarantined mail, and Drive-side access to `Chat-bound space`s ([DES-009](DES-009-chat-bound-drive-space-governance.md)). Delegated/shared mailboxes (`mailbox_delegates`) are **off by default** (opt-in per `AgentGrant`). `Federated DM` / `Federated room` reads carry explicit `[EXTERNAL FEDERATED]` provenance framing (posting remains confirmation-gated); `CONFIDENTIAL` calendar events follow existing owner/viewer ACLs.

4. **Coarse Metadata-First Tool Set (~18–19 tools) & Untrusted-Input Containment:**
   - Avoid CRUD sprawl and upfront prompt bloat by exposing a coarse, task-oriented tool set backed by the shared `agent` domain service:
     - **Mail:** search, get thread, upsert draft, organize (tags/archive/snooze), send, trash.
     - **Calendar:** list, get, freebusy, propose/mutate.
     - **Drive:** search, read text, write draft, share, delete.
     - **Chat:** list channels, read messages, post message.
     - **Meta:** `agent_action_status`.
   - Emit accurate MCP Tool Annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) as client UX hints only (never as enforcement).
   - Enforce **metadata-first retrieval**: list/search tools return headers and metadata only; body/content fetches wrap output in a structured untrusted-content envelope (`untrusted_content: true`, provenance `source`, `truncated`, plain text stripped of HTML/scripts/invisible bidi and zero-width characters, with no raw HTML or executable attachments) capped at **64 KiB/item, 256 KiB/response, and 25 items/list**.

5. **Server-Enforced Out-of-Band Confirmation (`PendingAgentAction`):**
   - Calling any `*:act` tool validates inputs and persists an immutable canonical payload + SHA-256 digest + human-readable preview as a **`PendingAgentAction`** (default **15-minute TTL**, org max **60 minutes**; concurrent pending-action spam cap of **10** per user/grant).
   - `/mcp` responds via **MCP URL-mode elicitation (`mode: "url"`, JSON-RPC error `-32042`)**; `/api/v1/agent/*` and `setjoin-agent` return structured `confirmation_required` metadata (`action_id`, `confirm_url`, `expires_at`, `summary`).
   - Only a real human interactive Setjoin session at `/agent/confirm/:actionId` (never an agent token) may **Approve** or **Reject** (no agent-side edits). Approval executes at most once (`UPDATE ... WHERE status = 'pending' AND expires_at > now() RETURNING` inside `ScopedTx`) and re-evaluates `PolicyGate` + reducer authorization at approval time. Completion uses polling (`agent_action_status`).

6. **Dual-Layer Audit & SQL Table Security Classes (`ARCH-038`):**
   - **Layer 1 (`agent_audit_log`):** Monthly range-partitioned append-only table logging **every read and write** with metadata only (timestamp, `user_id`, `agent_grant_id`, `client_id`, tool, target IDs, outcome, confirmation ID — never full message or file bodies). `user_scoped` (`FORCE RLS`) for user self-view plus org-admin read/export via `AdminReadTx`, governed by org `audit_policy` retention and never user-deletable.
   - **Layer 2 (Domain Audit Attribution):** Mutating transactions propagate `SET LOCAL app.current_agent_grant_id` via `ScopedTx` so `mailbox_audit_log.details`, `drive_audit_log.after_state`, and `chat_audit_log.after_state` record acting `agent_grant_id` in the same transaction while preserving tamper-evident audit chain checksums.
   - **`agent_grants`** and **`agent_pending_actions`** are `user_scoped` (`FORCE RLS` on `app.current_user_id`). A `ScheduleRunner` sweep expires stale pending actions and purges expired rows after 30 days (audit records retained).

7. **Double Opt-In & UI Surfaces:**
   - Gate the entire feature behind a default-OFF `feature.agent_access` toggle in `feature_toggles` plus explicit per-user `AgentGrant` creation.
   - When enabled, Webmail and Admin Portal expose: `/agent/confirm/:actionId` (immutable preview + countdown + Approve/Reject), Webmail Settings → Connected Agents (step-up grant creation/revocation, open pending actions with live `SyncCoordinator` badge, personal audit log), and Admin Portal → Agent Access (toggle, max-scope ceiling, allowed OAuth client IDs / CIMD policy, TTL caps, emergency grant revocation, org audit viewer/export).

## Considered options

- **Separate sidecar process calling Setjoin over JMAP/REST:** Rejected. Duplicates HTTP/auth/rate-limit surfaces, cannot enforce `ScopedTx` + `SET LOCAL app.current_agent_grant_id` atomically with reducers, and adds deployment complexity (`ARCH-037`).
- **Client-side MCP form elicitation or CLI stdin prompt for confirmation:** Rejected. The MCP host/CLI runs inside the agent's untrusted loop; prompt injection or a compromised client could auto-confirm high-impact egress.
- **Open Dynamic Client Registration (DCR):** Rejected. Deprecated in modern MCP security guidance due to Confused Deputy attacks against consent flows.
- **Cross-user service accounts or silent user impersonation:** Rejected. Breaks R1–R4 tenant isolation and hides agent vs. human attribution in compliance/eDiscovery audits.
- **Exposing Org Admin or 50+ granular CRUD tools in v1:** Rejected. Expands blast radius unnecessarily and degrades agent reasoning via context-window bloat.

## Consequences

- Agents never hold raw passwords or cookies, never bypass PL/pgSQL reducers or `FORCE RLS`, and cannot autonomously trigger outbound egress or destructive mutations without out-of-band human confirmation.
- Implementation proceeds in three incremental slices under `#148`, all remaining dark behind `feature.agent_access` (default OFF) until rollout approval:
  - **S1:** SQL schema + RLS + `AgentGrant` + `PolicyGate` (`ProtocolSurface::Agent`) + read-only `/mcp` & `/api/v1/agent/*`.
  - **S2:** `PendingAgentAction` + `/agent/confirm/:actionId` + Connected Agents UI + `write_local` / `act` tools + dual-layer audit + `ScheduleRunner` expiry.
  - **S3:** Cross-platform `setjoin-agent` CLI + `SKILL.md` in `clients/rust/` + Admin Portal → Agent Access.
