# ADR: ARCH-038 — Unconditional `FORCE RLS`, capability `ScopedTx`, and Two-Layer Authorization (`PolicyGate` + domain-native ACLs)

- **Status:** Accepted & Implemented (post-Go target architecture; landed in Wave 1, PR `#613`; supersedes `ARCH-006`'s opt-in RLS deferral; extends `ARCH-012` [approval], `ARCH-018`, `ARCH-020`, and [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md))
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#527](https://github.com/setjoin/setjoin/issues/527)
- **Numbering note:** Originally drafted as `ARCH-031` in `#527`; renumbered to `ARCH-038` because `ARCH-031` was assigned to [ARCH-031: Go Is Deleted](ARCH-031-go-is-deleted.md).

## Context

Under `ARCH-006` (and its 2026-07-05 addendum), native PostgreSQL `FORCE ROW LEVEL SECURITY` remained opt-in and inert whenever `DB_DSN` connected as the superuser/owner `mail` credential. Meanwhile, `server/crates/pg` already isolates `tokio-postgres` to a single crate, `ARCH-018` established the `SECURITY DEFINER` scope-helper recipe across eight tables, and `ARCH-020` built a deep closure-table effective-access module for Drive. As Setjoin consolidates into `setjoind` ([ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md)), authorization and database isolation need to be fail-closed at runtime and unbypassable at compile time without replacing rich domain semantics with a leaky global tuple mirror.

## Decision

1. **Make non-bypass `setjoin_app` + `FORCE ROW LEVEL SECURITY` unconditional (superseding `ARCH-006`'s opt-in posture).**
   - `DB_DSN` must connect as a non-owner, `NOBYPASSRLS` role (`setjoin_app`). `setjoind` enforces PostgreSQL ≥17.11 / 18.6 (`CVE-2026-14666`, `#521`) and refuses to boot if `DB_DSN` holds `SUPERUSER` or `BYPASSRLS` (after the two-release preflight window below).
   - Retain explicit R1–R3 `WHERE` ownership predicates in SQL as defense in depth and retain `ARCH-018`'s `SECURITY DEFINER STABLE SET search_path = pg_catalog, public` (`setjoin_worker`-owned) scope-helper recipe.
2. **Deepen `server/crates/pg` into four unforgeable capability transaction types (`ScopedTx`).**
   - Domain crates never receive a raw database pool. Transactions are minted only from verified principals:
     - **`MailboxTx<ReadOnly | ReadWrite>`**: minted only by `server/crates/authz` for owned or grant-verified delegated/shared mailboxes (`mailbox_delegates` / `#419`). Sets both `SET LOCAL app.current_mailbox_id` (target) and `SET LOCAL app.current_user_id` (acting user for audit); `ReadOnly` enforces `BEGIN READ ONLY` and exposes no mutating methods at compile time.
     - **`UserTx`**: sets `SET LOCAL app.current_user_id` for mailbox-less user domains (`ARCH-012` approvals, Drive, Chat, Meet, `Guest account`s).
     - **`AdminReadTx` / `AdminWriteTx`**: requires `AdminPrincipal` (live active governed role-group IDs + org/OU/domain scope reach resolved once per request in `server/crates/authz`). `AdminWriteTx` uses a type-state audit guard that prevents `.commit()` without attaching an `AuditEvent` written in the same transaction; `AdminReadTx` (`BEGIN READ ONLY`) requires an `AuditEvent` on sensitive content/eDiscovery reads (e.g., `chat.ediscovery`). Cross-user org-admin ops use `DB_WORKER_DSN` explicitly.
     - **`WorkerTx`**: backed by `DB_WORKER_DSN` (`setjoin_worker` `BYPASSRLS`), constructible only inside `workers` / inbound protocol delivery composition and unreachable from HTTP handlers.
3. **Adopt a Two-Layer Authorization Model (rejecting a global shadow Zanzibar tuple table).**
   - **Layer 1 — Unified Outer `PolicyGate`:** A single fail-closed admission seam in `server/crates/authz` + `conditional-access`, parameterized by `ProtocolSurface`, serving **every** interactive protocol (`HTTP`, `JMAP`, `DAV`, `WS`/`SSE`, `IMAP`, `SMTP` submission, `LDAP`). Evaluates session revocation/CAE, Conditional Access, Device Trust, Guest constraints, app entitlements, and admin JIT/SoD once before domain execution. No domain ACL may ever widen an outer cap.
   - **Layer 2 — Domain-Native Resource Access + Shared Group Resolver:** Each domain retains its authoritative relational ACL/membership model (Drive keeps `ARCH-020`'s closure-table effective-access module; Mail/Chat/Meet keep their `ARCH-018` liveness-filtered helpers). One shared org/AD group-membership resolver feeds Drive ACLs, Calendar sharing, Admin scope-sets, and Conditional Access consistently.
4. **Enforce a three-class table security manifest in CI.**
   - Extend `ARCH-037`'s static table-ownership CI manifest so every table in `sql/` declares one of three security classes: `mailbox_scoped` (`FORCE RLS` → `MailboxTx`), `user_scoped` (`FORCE RLS` → `UserTx` + `ARCH-018` helpers), or `org_global` / `system_only` (read-only/public or `AdminTx`/`WorkerTx`-only; global `INSERT ... ON CONFLICT` dedup such as `drive_chunks`/`blobs` routed via `WorkerTx` or a dedicated scoped helper to avoid PostgreSQL's `ON CONFLICT` SELECT-policy anti-oracle trap recorded in `ARCH-018`).
5. **Two-release preflight-gated upgrade path for existing installs.**
   - Release N adds automated least-privilege role/DSN provisioning (`setjoin_app`, `setjoin_worker`, `setjoin_owner`, `apply_worker_ownership()`, PG ≥17.11/18.6 check) to `mailctl` / `setjoin-updater` and logs a loud startup warning if `DB_DSN` still has `SUPERUSER`/`BYPASSRLS`.
   - Release N+1 switches to hard fail-closed startup refusal on privileged `DB_DSN`.

## Considered options

- **Global Zanzibar `(subject, relation, object)` tuple table across all 22 domains:** Rejected. Forces either a drift-prone shadow copy of every membership table or flattening away incompatible domain semantics (Meet's inverse `left_at` vs. `banned_at` filters in `ARCH-018`, Drive's closure-table inheritance breaks and revocation journal in `ARCH-020`, Mail's immutable `mailbox_id`).
- **Keep `FORCE RLS` permanently opt-in (`ARCH-006` addendum):** Rejected. Leaves production installs exposed to single-point predicate omissions unless operators manually opt in; automated provisioning removes the operational barrier.
- **Drop explicit R1–R3 SQL `WHERE` predicates once `FORCE RLS` is mandatory:** Rejected. Retaining R1–R3 keeps static guards effective, helps the query planner (`#521` partition/index selection), and maintains defense in depth.

## Consequences

- Cross-mailbox and cross-user isolation is enforced simultaneously by the Rust compiler (`ScopedTx`), static SQL guards (R1–R3 + three-class table manifest), and PostgreSQL at runtime (`FORCE RLS` on `setjoin_app`).
- All interactive protocols share one revocation, Conditional Access, Device Trust, and Guest admission module (`PolicyGate`).
- Downstream `ScopedTx` prototyping (`#524`) and per-domain cutover specs inherit the exact 4-type capability contract and `ARCH-018` helper discipline.
