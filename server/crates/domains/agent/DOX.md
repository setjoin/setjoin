# `setjoin-agent` (`server/crates/domains/agent`)

Domain crate owning the **Agent Access Door** business logic (`#719`, [ARCH-039](../../../docs/adr/ARCH-039-agent-access-door.md)):
- Personal `AgentGrant` lifecycle (`grants.rs`): listing, step-up-gated creation (default `read`-only scopes, 30d default / 90d max / 14d idle expiry, SHA-256 hashed `sja_...` secret returned once), step-up-gated widening, immediate revocation, and metadata-only `agent_audit_log` listing under `UserPrincipal` (`ProtocolSurface::Http` ONLY).
- Stateless Streamable HTTP MCP shell (`mcp.rs`): `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call` (`agent_who_am_i`), and `me` inspection under `AgentPrincipal` (`ProtocolSurface::Agent` ONLY), recording metadata-only audit rows in `agent_audit_log` without message/file bodies or token secrets.
- Typed SQL contracts (`sql.rs`, `SQL_CONTRACTS`) registered in `verify-sql-contracts`.

## Security Invariants

1. Zero `AppPool`, `WorkerPool`, `ScopedExecutor`, `::mint`, or `deadpool_postgres` imports — all DB I/O runs through `TxFactory` with sealed `UserPrincipal` / `AgentPrincipal`.
2. Zero cross-domain crate dependencies.
3. Grant minting and scope/delegation widening consume single-use `mfa_reauth_step_ups` proofs (`agent.grant.create` / `agent.grant.widen`) inside PL/pgSQL reducers `agent_grant_create` and `agent_grant_widen`.
4. `AdminPrincipal` / `AdminReadTx` / `AdminWriteTx` are never reachable on `ProtocolSurface::Agent`.
