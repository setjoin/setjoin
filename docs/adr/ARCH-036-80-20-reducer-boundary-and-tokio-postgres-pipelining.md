# ADR: ARCH-036 — 80/20 `Reducer` boundary, `tokio-postgres` 1-RTT pipelining, and CI SQL contract verification

- **Status:** Accepted & Implemented (post-Go target architecture; landed in Wave 1, PR `#613`; amends `ARCH-028`; builds on [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), [ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), and [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md); informed by `#224` measurement in [set_seen.rs](../../server/crates/domains/jmap/src/set_seen.rs) and [PgBouncer/FORCE RLS pipelining research](../research/2026-11-22-pgbouncer-pipelining-force-rls.md))
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#526](https://github.com/setjoin/setjoin/issues/526) (incorporating [setjoin/setjoin#524](https://github.com/setjoin/setjoin/issues/524) as a mandatory Linux/CI gate)

## Context

`ARCH-028` kept PL/pgSQL `Reducer`s as the default home for multi-statement business logic after `#214`/`#224` measured `jmap_email_set_update` (`messages`/`message_tags`, partitioned by `received_at` with 23 indexes per partition, addressed by `id` without `received_at`): 14 unnamed statements spent `~11–14 ms` per command in the planner versus `~0.03 ms` inside a PL/pgSQL reducer whose server-connection plan cache survives PgBouncer transaction pooling (see [server/crates/domains/jmap/src/set_seen.rs](../../server/crates/domains/jmap/src/set_seen.rs)). Meanwhile, Setjoin accumulated ~795 PL/pgSQL reducer files — most of them operating on **non-partitioned** tables — while `server/crates/pg`'s `run_receipted_command` previously spent **6–9 network RTTs** per command (`RecyclingMethod::Verified` +1 RTT, three separate scope queries, command, receipt, `COMMIT`). Primary-source research ([docs/research/2026-11-22-pgbouncer-pipelining-force-rls.md](../research/2026-11-22-pgbouncer-pipelining-force-rls.md), `#521`) established how `tokio-postgres` `0.7.18` achieves 1-RTT pipelining over PgBouncer transaction pooling safely alongside `FORCE RLS`.

## Decision

1. **Formalize the 80/20 `Reducer` boundary (amending `ARCH-028`).**
   - **Keep as PL/pgSQL `Reducer`s (~15–20%):**
     1. Hot mutations addressing `received_at`-partitioned tables by `id` (`messages`, `message_tags`) where server-side plan caching avoids the 23-index-per-partition planning cliff (`#224`);
     2. Multi-item batches requiring per-item savepoint isolation (`BEGIN ... EXCEPTION`, e.g., JMAP `/set` partial `updated`/`notUpdated` maps);
     3. Complex set-based or recursive DB primitives (`ARCH-020` Drive closure-table effective-access, `jmap_entity_changes`, inbound delivery/rules); and
     4. `ARCH-018` `SECURITY DEFINER` RLS scope helpers (`setjoin_worker`-owned).
   - **Write in typed Rust + 1-RTT CTE/pipelined SQL (~80%):** Non-partitioned domain CRUD, admin consoles, compliance/policy workflows, directory sync, approvals, bookings, and user settings.
   - **Mandatory Linux/CI benchmark gate (folding in `#524`):** No partitioned-table `Reducer` may ever be retired into Rust unless a Linux/CI `server/tools/bench-mark-read` benchmark under PostgreSQL ≥17.11/18.6 + PgBouncer proves p50/p95 latency and DB CPU ≤ the PL/pgSQL baseline.
2. **Standardize permanently on `tokio-postgres` inside `server/crates/pg` (`ScopedTx`), rejecting `sqlx`.**
   - `tokio-postgres` `Client` is `Send + Sync` (`&self`) and flushes concurrently polled `tokio::join!` requests in **1 TCP RTT**, whereas `sqlx::PgConnection` requires `&mut self` (blocking pipelining) and `sqlx::raw_sql()` lacks bind parameters (`#521`).
   - **Wire & pooling rules:**
     - Switch `deadpool-postgres` recycling from `RecyclingMethod::Verified` (+1 RTT ping on every checkout) to `RecyclingMethod::Fast` (0 RTT, dead-socket retry only before first write).
     - Collapse `LOCKED_MAILBOX_SCOPE` + `USER_SCOPE` + `AUDIT_SCOPE` into **one** merged preceding pipelined `SELECT set_config(...), pg_advisory_xact_lock(...)` statement. **Never** embed `set_config` inside the same CTE query as an RLS-protected table (planner `InitPlan` ordering can read stale/empty GUCs).
     - Default to **unnamed extended queries (`query_typed_raw`)**, casting custom enums/domains to `text` in result lists to prevent `tokio-postgres`'s named `TYPEINFO_QUERY` fallback.
     - Permit opt-in **bounded LRU named prepared statements** (never `deadpool-postgres`'s unbounded `StatementCache`) only on proven high-frequency static queries with PgBouncer ≥1.24 (`max_prepared_statements ≥ 200`, `server_reset_query_always = 0`), PostgreSQL ≥17.11/18.6 (`CVE-2026-14666`), and `plan_cache_mode = force_custom_plan` where tenant skew exists.
3. **Verify static Rust SQL against disposable Postgres in CI (zero proc-macro compile tax).**
   - Declare all Rust SQL statically in a typed query catalog (zero runtime SQL string interpolation).
   - Enforce a CI guard (`scripts/guards/check-rust-sql-contracts.sh`) that loads the canonical schema into disposable Postgres 17/18 and validates every static Rust SQL statement via `PREPARE` + parameter/result-column type checking + `setjoin_app` `FORCE RLS` checks (complementing [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md)/[ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md) table-ownership and R1–R3 guards), avoiding `sqlx::query!` proc-macro bloat across the 50-crate workspace.
4. **Preserve single-transaction atomicity and pipelined `Unknown`-commit safety.**
   - Every mutating command commits **data + state/`seq` bump + audit + `WorkQueue` outbox + `rust_operation_receipts`** in **one PostgreSQL transaction** via `ScopedTx` ([ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md)).
   - Always pipeline `BEGIN ... COMMIT` with non-short-circuiting **`tokio::join!`** (never `tokio::try_join!`, which drops trailing `COMMIT` mid-flight).
   - Use 1-RTT pipelined `COMMIT` **only** when all aborting business validations (`BZ*`, quotas/caps) raise errors in SQL so Postgres enters `25P02` before `COMMIT` (falling back to a 2-RTT interactive `ScopedTx` whenever Rust must branch on intermediate rows before committing).
   - On any socket loss, timeout, or cancellation without a prior server `ErrorResponse`, return `CommandOutcome::Unknown { operation }`, quarantine the connection (`Object::take`), and issue `CancelRequest` so `pg_advisory_xact_lock` releases promptly.
5. **Opportunistic migration only (no speculative rewrite of ~795 working reducers).**
   - Apply the 80/20 boundary immediately to **all new post-Go domain commands**.
   - Migrate existing non-partitioned PL/pgSQL `Reducer`s **only opportunistically** when refactoring or deepening a domain, retiring each reducer behind parity tests rather than running a speculative big-bang rewrite.

## Considered options

- **Adopt `sqlx` (`query!` macros) across `server/`:** Rejected (`#521`). `&mut self` blocks `tokio::join!` 1-RTT pipelining, `raw_sql()` lacks bind parameters, and compile-time macros / `.sqlx/` caches add heavy friction across 50 crates.
- **Re-implement all ~795 reducers in Rust unconditionally (including partitioned `messages`/`message_tags`):** Rejected (`#224`). Pays the 23-index-per-partition planning cliff and re-builds JMAP per-item savepoint loops without gain.
- **Keep 100% of new business logic in PL/pgSQL indefinitely:** Rejected. Forces weakly typed PL/pgSQL boilerplate for simple non-partitioned CRUD/admin/workflow commands where 1-RTT Rust CTEs over `ScopedTx` are faster to maintain and statically checked.

## Consequences

- Cuts `server/crates/pg` `run_receipted_command` overhead from 6–9 RTTs down to 1 RTT for SQL-validated commands while preserving exact `Unknown`-commit recovery and `FORCE RLS` guarantees.
- Stops PL/pgSQL sprawl on new non-partitioned features while protecting hot partitioned mail paths with an empirical Linux/CI benchmark gate.
