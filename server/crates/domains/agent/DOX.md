# `setjoin-agent` (`server/crates/domains/agent`)

Domain crate owning the **Agent Access Door** business logic (`#719`, `#721`, [ARCH-039](../../../docs/adr/ARCH-039-agent-access-door.md)):
- Personal `AgentGrant` lifecycle (`grants.rs`): listing, step-up-gated creation (default `read`-only scopes, 30d default / 90d max / 14d idle expiry, SHA-256 hashed `sja_...` secret returned once), step-up-gated widening, immediate revocation, and metadata-only `agent_audit_log` listing under `UserPrincipal` (`ProtocolSurface::Http` ONLY).
- Untrusted-content framing & sanitization (`framing.rs`): metadata-first list caps (25 items/list), `{ untrusted_content: true, source, truncated, content }` body envelope stripping HTML/scripts/styles, executable attachments, Unicode bidi (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E–U+200F`), and zero-width chars (`U+200B–U+200D`, `U+FEFF`), capped at 64 KiB/item and 256 KiB/response on clean UTF-8 boundaries, plus S/MIME encrypted redaction.
- Read-only Mail (`mail.rs`: `mail_search`, `mail_get_thread`) under `mail:read` + `ReadCapability`: hard-excludes `Spam` (`location`) and `Quarantined` (`quarantine`) messages even without folder filters, denies `mailbox_delegates` unless `grant.allow_delegated_mailboxes == true`, filters executable attachments, and redacts `crypto_type = 'smime-encrypted'`.
- Read-only Calendar (`calendar.rs`: `calendar_list`, `calendar_get`, `calendar_freebusy`) under `calendar:read` + `CalendarCapability`: honors `CONFIDENTIAL` / `PRIVATE` owner vs shared viewer ACLs (`calendar_effective_acl` / `jmap_calendar_event_get_shared` redaction rules) and `allow_delegated_mailboxes` on delegated `mailbox_id`.
- Stateless Streamable HTTP MCP shell (`mcp.rs`) & REST `/api/v1/agent/{me,mail/*,calendar/*}` (`ProtocolSurface::Agent` ONLY): `initialize`, `notifications/initialized`, `ping`, `tools/list` (with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`), `tools/call`, recording metadata-only `agent_audit_log` rows for every read without message/event bodies or token secrets.
- Typed SQL contracts (`sql.rs`, `SQL_CONTRACTS`) registered in `verify-sql-contracts`.

## Security Invariants

1. Zero `AppPool`, `WorkerPool`, `ScopedExecutor`, `::mint`, or `deadpool_postgres` imports — all DB I/O runs through `TxFactory` with sealed `UserPrincipal` / `AgentPrincipal` / `MailboxPrincipal` (`ReadCapability` / `CalendarCapability`).
2. Zero cross-domain crate dependencies.
3. Grant minting and scope/delegation widening consume single-use `mfa_reauth_step_ups` proofs (`agent.grant.create` / `agent.grant.widen`) inside PL/pgSQL reducers `agent_grant_create` and `agent_grant_widen`.
4. `AdminPrincipal` / `AdminReadTx` / `AdminWriteTx` are never reachable on `ProtocolSurface::Agent`.
