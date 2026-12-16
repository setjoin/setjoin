# ADR: ARCH-039 — Agent Access Door (MCP, CLI, `AgentGrant`, `PendingAgentAction`, and Dual-Layer Audit)

- **Status:** Accepted. [PR #688](https://github.com/setjoin/setjoin/pull/688) recorded this decision for [#148](https://github.com/setjoin/setjoin/issues/148). [PR #743](https://github.com/setjoin/setjoin/pull/743) delivered [implementation spec #718](https://github.com/setjoin/setjoin/issues/718).
- **Date:** 2026-12-01
- **Authority:** [setjoin/setjoin#148](https://github.com/setjoin/setjoin/issues/148); builds on [ARCH-005](ARCH-005-asymmetric-jwt-jwks.md), [ARCH-011](ARCH-011-repository-layout.md), [ARCH-035](ARCH-035-edge-tls-delegation-and-openapi-contract-strategy.md), [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), [ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), and [DES-009](DES-009-chat-bound-drive-space-governance.md).

> **Delivery note · 2026-12-16.** The original implementation seeded `feature.agent_access` [off in V307](https://github.com/setjoin/setjoin/blob/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/sql/dbschema/V307__agent_access_foundation.sql#L177-L183). [First Core GA W1 #805](https://github.com/setjoin/setjoin/pull/805) adopted the [V311 fresh-install default](https://github.com/setjoin/setjoin/blob/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/sql/dbschema/V311__admin_switches_registry_cutover.sql#L196) of **on** under [#762](https://github.com/setjoin/setjoin/issues/762) and [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md). V311 also [updates existing switch values](https://github.com/setjoin/setjoin/blob/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/sql/dbschema/V311__admin_switches_registry_cutover.sql#L284-L285).
>
> When an administrator disables the protocol, Setjoin blocks agent requests and [cancels pending actions](https://github.com/setjoin/setjoin/blob/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/sql/dbschema/V311__admin_switches_registry_cutover.sql#L308-L315). Enabling the protocol grants no access by itself. Grant issuance, high-impact action approval and rollout qualification remain separate decisions.
>
> [W5 #802](https://github.com/setjoin/setjoin/issues/802) covers rule execution, limited attribution and previews for users and administrators. The agent rule tools and grant advisor in the design below remain [post-GA work under #770](https://github.com/setjoin/setjoin/issues/770). See the [program directory](../agents/PROGRAM_STATUS.md#agent-access-door-and-rules) for current ownership.

## Context

Users increasingly connect AI assistants to their mail, calendar, drive, and chat. Without a governed access door inside Setjoin, users either paste sensitive content into external assistants or hand over raw account credentials and session cookies. At the same time, inbound email, calendar invites (`.ics`), shared Drive files/comments, and chat messages are untrusted external input that can carry indirect prompt-injection payloads. Giving an agent simultaneous access to private data, untrusted content, and autonomous external egress ("the Lethal Trifecta") turns ordinary message ingestion into an exfiltration and destructive-mutation risk.

With the Go-free rewrite (`ARCH-031`), `setjoind` modular monolith (`ARCH-037`), and `PolicyGate` + `ScopedTx` + unconditional `FORCE RLS` (`ARCH-038`) in place, Setjoin needs a clean-room, reducer-governed agent access architecture before any implementation begins.

## Decision

1. **Topology & Transports (`setjoind` `http` subsystem + cross-platform `setjoin-agent` CLI + `SKILL.md`):**
   - Implement one server-side agent task service in `server/crates/domains/agent` inside `setjoind`, mounted under the existing `http` subsystem as `ProtocolSurface::Agent` (no fifth subsystem) behind `PolicyGate` and `ScopedTx`.
   - Expose **Streamable HTTP MCP** at `/mcp` (stateless JSON-RPC `POST` with optional request-scoped SSE, strict `Origin` header validation returning `403` to prevent DNS rebinding, and `/.well-known/oauth-protected-resource` discovery per RFC 9728) and **OpenAPI 3.1 `EdgeContract` JSON endpoints** at `/api/v1/agent/*` (`ARCH-035`).
   - Ship a standalone, cross-platform thin end-user CLI binary **`setjoin-agent`** (separate from operator/DB-admin `mailctl`) in `clients/rust/` (`clients/Cargo.toml`) supporting `setjoin-agent <domain> <cmd> --json`, `setjoin-agent login`, and `setjoin-agent mcp-stdio` (a local `stdio` bridge to Streamable HTTP), and read-only `setjoin-agent skill export`, embedding a frozen skill bundle under `clients/rust/setjoin-agent/skill/` (`SKILL.md` ≤200 lines + 1-level `references/{mail,calendar,drive,chat}.md`, `<500` lines total across the bundle, via `include_str!`).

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

4. **Coarse Metadata-First Tool Set (~21–22 tools) & Untrusted-Input Containment:**
   - Avoid CRUD sprawl and upfront prompt bloat by exposing a coarse, task-oriented tool set backed by the shared `agent` domain service:
     - **Mail & Rules:** search, get thread, upsert draft, organize (tags/archive/snooze), send, trash, `rules_list`, `rules_preview` (read-only 90-day Inbox Replay + `HURT` collision report under `mail:read`), and `rules_propose` (`mail:act` staging a `PendingAgentAction` with the replay + `HURT` diff).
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

7. **Admin Protocol Switch, Grant Right-Sizing & UI Surfaces (`ARCH-041`):**
   - Govern `/mcp` and `/api/v1/agent/*` via a **default-ON** `agent_access` Admin Protocol Switch (administrators in regulated/air-gapped deployments may disable it org-wide as a kill-switch), paired with mandatory per-user MFA step-up `AgentGrant` creation so no agent acts without explicit user delegation.
   - Webmail and Admin Portal expose: `/agent/confirm/:actionId` (immutable preview + replay/`HURT` summary + countdown + Approve/Reject), Webmail Settings → Connected Agents (step-up grant creation/revocation, 1-click least-privilege scope narrowing from `agent_audit_log` unused-scope and rejection history, open pending actions with live `SyncCoordinator` badge, personal audit log), and Admin Portal → Agent Access (protocol switch, max-scope ceiling, allowed OAuth client IDs / CIMD policy, TTL caps, unused/high-regret grant advisor, emergency revocation, org audit viewer/export).

8. **Runtime Skill Immutability, Zero Agent Memory & Two-Tier Replay Verification:**
   - `ProtocolSurface::Agent` is permanently **zero-free-form-memory**: Setjoin stores no agent-writable memory scratchpads, preferences, or unconfirmed standing instructions server-side; agents may propose deterministic Mail Rules only via `rules_propose` (`PendingAgentAction` approved by a human on `ProtocolSurface::Http`), after which PL/pgSQL `apply_rules()` executes deterministically with zero LLM involvement.
   - Slice S3's bundled `SKILL.md` is frozen at runtime, explicitly instructs client harnesses never to distill `untrusted_content: true` envelopes or `[EXTERNAL FEDERATED]` reads into persistent client memory or skills, and enforces its `≤200` / `<500` line caps, 1-level `references/` layout, mandatory safety clauses, and `skill export` byte-equality inside `cargo test -p setjoin-agent`.
   - Verification splits cleanly across `AI_ASSISTED_TESTING.md` gate classes: **merge-blocking CI** runs deterministic, zero-LLM Rust replay fixtures over `mcp::handle_jsonrpc` and `framing.rs` (bound as `enforced` in `feature-test-contracts.json` and pinned in `required-test-evidence.json`), while **release-blocking qualification** (`docs/verification/`) requires a ≥2-model-family directional-regret receipt with a 0%-tolerance hard `HURT` block on any prompt-injection tool trigger, `untrusted_content: true` persistence attempt, or `-32042`/`BZ330` retry loop (plus non-regression on benign domain flows and an A/B check of `with SKILL.md` vs. bare MCP `tools/list` / `--help` so the skill bundle is pruned or dropped if it does not measurably improve accuracy or cut turns/tokens) before admitting `feature.agent_access` for rollout or shipping material rewrites to `SKILL.md`.

## Considered options

- **Separate sidecar process calling Setjoin over JMAP/REST:** Rejected. Duplicates HTTP/auth/rate-limit surfaces, cannot enforce `ScopedTx` + `SET LOCAL app.current_agent_grant_id` atomically with reducers, and adds deployment complexity (`ARCH-037`).
- **Client-side MCP form elicitation or CLI stdin prompt for confirmation:** Rejected. The MCP host/CLI runs inside the agent's untrusted loop; prompt injection or a compromised client could auto-confirm high-impact egress.
- **Open Dynamic Client Registration (DCR):** Rejected. Deprecated in modern MCP security guidance due to Confused Deputy attacks against consent flows.
- **Cross-user service accounts or silent user impersonation:** Rejected. Breaks R1–R4 tenant isolation and hides agent vs. human attribution in compliance/eDiscovery audits.
- **Exposing Org Admin or 50+ granular CRUD tools in v1:** Rejected. Expands blast radius unnecessarily and degrades agent reasoning via context-window bloat.
- **Server-stored agent memory scratchpads or self-updating runtime skills:** Rejected. Inbound mail, `.ics` invites, shared Drive files, and federated chat are untrusted external inputs; persisting agent-distilled instructions or memory turns indirect prompt injection into durable cross-session memory pollution.

## Consequences

- Agents never hold raw passwords or cookies, never bypass PL/pgSQL reducers or `FORCE RLS`, and cannot autonomously trigger outbound egress or destructive mutations without out-of-band human confirmation.
- The design grouped the work into three areas. The [closure record](https://github.com/setjoin/setjoin/issues/148#issuecomment-7438830155) identifies the implementation and follow-up work.
  - **S1:** SQL schema + RLS + `AgentGrant` + `PolicyGate` (`ProtocolSurface::Agent`) + read-only `/mcp` & `/api/v1/agent/*`.
  - **S2:** `PendingAgentAction` + `/agent/confirm/:actionId` + Connected Agents UI + `write_local` / `act` tools + dual-layer audit + `ScheduleRunner` expiry.
  - **S3:** Cross-platform `setjoin-agent` CLI + `SKILL.md` in `clients/rust/` + Admin Portal → Agent Access.
