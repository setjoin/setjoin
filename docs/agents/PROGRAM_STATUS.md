# Program directory

Active program authority index. Consult the owning plan and the GitHub issue queue (`setjoin/setjoin`) for task-specific changes; this directory is not implementation or rollout permission. Production flags remain OFF unless a separate rollout decision explicitly enables them.

**Go-free Rust Rewrite (Spec `#25`) COMPLETED 2026-11-25 ([ARCH-031](../adr/ARCH-031-go-is-deleted.md)):** All server-side Go code (`mailserverd`, `authserverd`, `mailctl`, `asrbotd`, `shared/`, `tools/setjoin-release/`), Go oracle recorders, and pure-Go CI jobs/guards are deleted (`#142`). PL/pgSQL reducers (`sql/reducers/`, `sql/auth/reducers/`) remain authoritative on hot partitioned/recursive/savepoint paths ([ARCH-028](../adr/ARCH-028-rust-replaces-go-reducers-stay.md), [ARCH-036](../adr/ARCH-036-80-20-reducer-boundary-and-tokio-postgres-pipelining.md)).
- **Closure trail:** `#355b` (PR `#567`: native DAV/Drive Kerberos/SPNEGO), `#359` + Go-peer retirement (PR `#569`: `REHEARSAL-FORWARD-SITES = 0`, `GO_PEER_REFERENCES = 0`), `#141` Go-deletion dress rehearsal, Phase 4 pure-Rust E2E verification, and `#142` (`ARCH-031` Go deletion).
- **Post-Go Target Architecture & 2026-11 Stabilization COMPLETED:**
  - **Waves 1–3 (`#536`–`#562`, PRs `#613`, `#614`, `#615`):** `setjoind` modular monolith + `ScopedTx`/`PolicyGate`/`FORCE RLS` + 1-RTT pipelining + `check-rust-sql-contracts` (`ARCH-037`, `ARCH-038`, `ARCH-036`), unified delta sync + `SyncCoordinator` (`ARCH-032`), `WorkQueue` + `WorkerSupervisor` + Mark-and-Sweep Blob GC (`ARCH-033`), Two-Tier `tantivy` Search & eDiscovery (`ARCH-034`), and pure-`rustls` TLS + OpenAPI 3.1 `EdgeContract` (`ARCH-035`).
  - **Repository layout reorg (`#577`, PRs `#626`–`#628`):** Promoted `server/`, `sql/`, `sql/auth/`, `webmail/`, `deploy/`, `api/` to top level and split `scripts/` into `guards/`, `ci/`, `deploy/`, `dev/`.
  - **Client UI stack Wayfinder (`#616`–`#625`):** Reaffirmed SvelteKit 5 + Electron (`ARCH-013`) and shipped `MessageList.svelte` virtualization (`#625`).
  - **Hardening Waves 1–8 & retro guardrails (PRs `#639`–`#666`):** Closed domain/conformance/security findings, replaced `chrono`/`humantime` with `jiff`, and cleared all 12 known-red guards (`scripts/guards-known-red.txt` empty).
  - **Post-Go Architecture Deepening (`#670`–`#685`, PR `#686` open/ready for merge):** Retired `ScopedExecutor`/`deadpool-postgres`/`WorkerDatabase`/`CronScheduler` onto capability pools (`setjoin-pg` `mint` restricted to `setjoin-authz`/`setjoin-pg`), consolidated `PolicyGate`/`PolicyRuntime` in `setjoin-authz`, deepened domain crates (`blobs`, `meet`, `mail-security`, `platform`, `calendar`, `jmap`) behind `TxFactory` and injected ports, compiled `EdgeContract` routing into `setjoin-edge-contract`, retired the `setjoin-gateway` Cargo crate in favor of `setjoind` (keeping `ARCH-037` CLI shims), and cut webmail over to `SyncCoordinator` + native `ProblemError`.
- **Remaining open queue (GitHub issues):** Exchange-first launch matrix/verification (`#1`–`#20`), Agent access door (`#148`, ADR first), release trust roots (`#300`), and native client repo-split evaluation (`#336`).

## Active / held programs

- **Composable Workplace:** accepted product direction, documentation-only. Protected system apps, qualified provider seams, and owned lifecycle; no universal hot reload or implementation approval. Domain security/evidence owners and admitted defaults remain unchanged. See [product positioning](../product-positioning.md) and [Extension Control Plane](../design/extension-control-plane-public-system-apps.md).
- **Managed Dependency Coordination:** execution-held plan (plan quality 10/10) extending the signed updater with receipted local PostgreSQL/PgBouncer, native SeaweedFS, and optional Collabora compatibility groups under Manifest v2. No implementation is authorized; remote PostgreSQL and major/HA transitions remain deferred.

## Completed / gated 2026 programs

Historical logs, receipts, and open external release-claim gates for implemented 2026 programs (Whole-Codebase Security Coverage, Security Boundary Remediation + Deep-Scan ER / SEC-DP1, Meet Document Presentation & Semantic Replay, Office Foundation & Drive History, Exchange Replacement Contract, Architecture Deepening Round 3, Connectivity-Aware Sync & Resource QoS, Transactional Upgrade & Mail Continuity, Webmail Loading Performance, and Debt Consolidation) are archived in [PROGRAM_STATUS_HISTORY.md](../archive/PROGRAM_STATUS_HISTORY.md). All gated features remain default-OFF until a separate rollout decision admits them.

The exact work queue is the GitHub issue tracker ([skills.md](skills.md#issue-tracker)); completed, superseded, and cold backlog plans live under `retired-docs:superpowers/plans/archive/`.
