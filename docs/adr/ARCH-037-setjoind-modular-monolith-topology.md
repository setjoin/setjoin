# ADR: ARCH-037 — Post-Go modular monolith topology (`setjoind` subsystems, `AuthAuthority` seam, and separate `asrbotd`)

- **Status:** Accepted. [PR #613](https://github.com/setjoin/setjoin/pull/613) delivered the post-Go Wave 1 foundation in November 2026. [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) set the cutover target. Track retirement of the split launchers in [#759](https://github.com/setjoin/setjoin/issues/759) and updater retirement in [#778](https://github.com/setjoin/setjoin/issues/778). See [runtime and release evidence](../agents/PROGRAM_STATUS.md#runtime-and-release-evidence) for the inspected revision.
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#525](https://github.com/setjoin/setjoin/issues/525)
- **Numbering note:** Originally drafted as `ARCH-030` in `#525`; renumbered to `ARCH-037` because `ARCH-030` is reserved for `#317` ([server/tests/conformance/jmap/README.md](../../server/tests/conformance/jmap/README.md)).

## Context

During the Go-free rewrite, `server/` (then `server-rust/`) split runtime serving across `bins/gateway` (`setjoin-gateway` / `setjoin-server`) and `bins/auth` (`setjoin-auth`) behind `route-inventory.json` and HTTP proxying (`GATEWAY_RUST_AUTH_UPSTREAM`). Both processes share the same PostgreSQL cluster and schema (`ARCH-002`), yet paying a cross-process boundary duplicates HTTP listeners, TLS, trusted-proxy IP rules, threat/rate-limit gates, session-denylist caches, and DB connection pools, while adding JWKS/internal-key hops and dual outer/inner CSRF layers.

## Decision

1. **Unify `gateway` and `auth` into one thin composition-root binary (`bins/setjoind`).**
   - `bins/setjoind` owns zero domain business logic; it wires `crates/domains/*` and `crates/protocols/*` behind narrow interfaces in `crates/contracts`.
   - **`asrbotd`** remains a separate credential-free peripheral binary (`setjoin-asr-bot.service`), keeping `webrtc` and `unsafe-libopus` out of the process that holds Postgres and JWT signing credentials. **`mailctl`** remains a separate operator/schema/backup CLI binary (`setjoin-updater`, `release`, and standalone `setjoin-server`/`setjoin-auth` shims are retired pre-GA under [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)).
2. **Expose four coarse runtime `subsystems` (`--subsystems=...`, default `all`).**
   - Canonical domain term: **Subsystem** (never "role", avoiding collision with RBAC roles; see `CONTEXT.md`).
   - Values: `http`, `auth`, `protocols` (SMTP, IMAP, LDAP, Federation), and `workers` (cron, outbox, drains). Systemd socket activation remains the mechanism for binding privileged ports unprivileged.
3. **Integrate `auth` behind one narrow `AuthAuthority` seam with role-gated signing custody.**
   - When `http` and `auth` are co-located, `AuthAuthority` uses a zero-hop in-process adapter and removes `INTERNAL_API_KEY` from co-located paths.
   - JWT signing keys (`ES256`/`SM2`/`HS256`) load **only** when the `auth` subsystem is enabled. Split HA nodes running without `auth` hold only public verification keys and cross an optional remote `AuthAuthority` adapter (mTLS or rotating shared secret).
4. **One unified HTTP router, middleware pipeline, and pool/LISTEN layout.**
   - Post-Go, retire `route-inventory.json`. Mount `http` and `auth` routes on one router with a single `clientip` trust rule, single threat/rate-limit admission gate, and explicit per-route CSRF/auth policy (split `--subsystems=auth` nodes run the same router with only the `auth` route group mounted).
   - Co-located `http`, `auth`, and `protocols` share one request pool (`DB_DSN`) and one direct `LISTEN` connection (`DB_DIRECT_DSN`) feeding an in-process broadcast hub; `workers` keeps its own credential-separated `DB_WORKER_DSN` pool (`setjoin_worker`, preserving credential separation without `SET ROLE`).
   - Startup refuses to bind any listener on schema-version mismatch; `SIGTERM`/`SIGINT` runs a unified 30 s graceful drain across all active subsystems.
5. **Enforce domain isolation inside the monolith without splitting Postgres schemas.**
   - Keep one Postgres schema and one app pool to preserve cross-domain atomic transactions and avoid multiplying PgBouncer pools.
   - Retain `scripts/guards/check-rust-family-isolation.py` (zero direct Cargo dependencies between domain crates) and add a deterministic **static table-ownership CI guard** so each table declares one owning domain and cross-domain SQL fails CI unless backed by an explicit read contract.
6. **Direct pre-GA cutover to `setjoind.service` + `setjoind.socket` ([ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md), [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)).**
   - Because zero production deployments exist pre-GA, Setjoin jumps directly to `setjoind.service` (`--subsystems=all`) with `systemd` socket activation (`setjoind.socket`) for zero-`Connection-refused` package/OCI restarts and retires the standalone `setjoin-server`/`setjoin-auth` compatibility shims and `authserver.service` split pre-GA.

## Considered options

- **Fold `asrbotd` into `setjoind` as a fifth subsystem:** Rejected. Pulls `unsafe-libopus` and `webrtc` into the credential-holding authority process and bloats builds for installs without Meet captions.
- **22 Postgres schemas + 22 DB roles/pools for domain isolation:** Rejected. Multiplies PgBouncer pools, breaks cross-domain atomic transactions, and complicates `pg_dump`/upgrade continuity.
- **Keep `setjoin-gateway` + `setjoin-auth` permanently split over loopback HTTP:** Rejected. Retains dual middleware, JWKS staleness, `INTERNAL_API_KEY` plumbing, and double RSS on single-box self-hosted installs for two processes sharing one database.

## Consequences

- Single-VPS self-hosted installs drop from two authority daemons to one (`setjoind.service`), cutting steady-state RAM, config surface, and proxy latency while keeping HA split-subsystem scaling on the exact same binary.
- Downstream pillars on the `#520` Wayfinder map (`#527` `ScopedTx`/RLS in [ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), `#529` durable outbox/workers in [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md), `#531` edge TLS/contracts in [ARCH-035](ARCH-035-edge-tls-delegation-and-openapi-contract-strategy.md)) build against the unified `server/bins/setjoind` composition root and single `DB_DIRECT_DSN` fanout hub.
