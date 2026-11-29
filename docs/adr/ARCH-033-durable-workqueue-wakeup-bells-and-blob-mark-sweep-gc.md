# ADR: ARCH-033 — Durable `WorkQueue`, content-free `pg_notify` wakeup bells, `WorkerSupervisor`, and legal-hold-aware Mark-and-Sweep S3 Blob GC

- **Status:** Accepted & Implemented (post-Go target architecture; landed in Wave 2, PR `#614`; extends [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), [ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), and [ARCH-032](ARCH-032-unified-monotonic-delta-sync-and-client-coordinator.md); preserves `CONTEXT.md`'s `ScheduledAction` contract)
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#529](https://github.com/setjoin/setjoin/issues/529)

## Context

Setjoin previously ran 51 separate background worker loops (`worker_semantics.json`) polling scattered ad-hoc tables (`notify_intents`, `push_intents`, `eap_apply_jobs`, `bulk_role_jobs`, `mail_work_action_enqueue`, `security_event_enqueue`), with inconsistent shutdown drain bounds, a single-host session-affine cron lock (`cron:scheduler-single-flight`), and a process-local in-memory retry ledger for failed S3 WORM Object Lock arming (`blobs/DOX.md` — lost on restart). Meanwhile, `app_notify.sql` gated `feature.notify_decouple` to avoid Postgres's global `NOTIFY` `AccessExclusiveLock`, and trigger-maintained `blobs.ref_count` introduced hot-row lock contention on cross-user dedup blobs and silent drift risk whenever new tables referenced content-addressed blobs.

## Decision

1. **Consolidate internal async side-effects onto one durable `WorkQueue` (`FOR UPDATE SKIP LOCKED`), keeping `ScheduledAction` distinct.**
   - **`ScheduledAction`** (`scheduled_actions` + `scheduled_action_log`) remains the domain table for cancelable user-facing deferred intent (`send`, `snooze`, `remind`, `dsn`), enqueueing due work when `fire_at` arrives.
   - **`WorkQueue`** (`work_items` + `work_dead_letters`) owns all internal async side-effects, retries (including durable WORM Object Lock arming), push/webhook dispatch, search indexing, and admin bulk jobs. Protocol-specific wire state machines (`outbound_queue`, federation outbox) keep their dedicated schemas but run under the same supervisor.
   - **Contract:** At-least-once delivery, mandatory idempotent handlers, active-row `idempotency_key` deduplication (unique partial index coalescing duplicate enqueues), leases, jittered exponential backoff, per-kind concurrency caps, and durable `work_dead_letters` surfaced in health/metrics and inspectable/replayable via `mailctl`.
2. **Demote `pg_notify` strictly to tiny content-free wakeup bells, with unconditional batched decoupling and Postgres-only HA fanout.**
   - `pg_notify` carries only two tiny bell classes: `sync` (`SyncWakeup` `{scopeKind, scopeId, seq}` / `scope_revoked`, [ARCH-032](ARCH-032-unified-monotonic-delta-sync-and-client-coordinator.md)) and `work` (`{queue_kind}` to wake idle `WorkQueue` workers).
   - Batched decoupling (`notify_intents` drained via `SKIP LOCKED`) becomes unconditional, retiring the `feature.notify_decouple` toggle so user write transactions never contend on Postgres's global `NOTIFY` queue lock.
   - Missed `LISTEN` events are strictly latency hits, never data loss (workers poll immediately on `DB_DIRECT_DSN` reconnect; clients catch up from durable `seq` cursors).
   - **Multi-node HA wakeup fanout:** PostgreSQL `LISTEN` (batched decoupled bells) is the canonical wakeup bus for both single-node and standard multi-node HA deployments with zero required external broker. Any external Valkey/NATS wakeup broker is explicitly deferred until measured `NOTIFY` saturation proves a second adapter is needed.
3. **Unify all background loops under `WorkerSupervisor`.**
   - Runs inside `setjoind`'s `workers` subsystem ([ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md)) over `WorkerTx` ([ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), `DB_WORKER_DSN`).
   - Verifies `rolbypassrls OR rolsuper` (`#531 F3`) once at supervisor boot (fail-closed).
   - Replaces single-host session-affine cron locks (`cron:scheduler-single-flight`) with durable Postgres `FOR UPDATE SKIP LOCKED` schedule leases so multi-node HA `workers` share load and fail over immediately.
   - Enforces uniform cancellation and join within `setjoind`'s 30 s graceful drain budget.
4. **Replace trigger-maintained `blobs.ref_count` with immutable blob registry + race-safe, legal-hold-aware Mark-and-Sweep S3 GC.**
   - **Write path:** Uploads write immutable `blobs(sha256, size_bytes, created_at, status, worm_status, ...)` rows with no ref-count triggers; WORM Object Lock arming is enqueued atomically onto `WorkQueue`.
   - **CI Blob-Reference Manifest:** Alongside [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md)/[ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md)'s table manifest, one CI-checked manifest (`config/blob-reference-manifest.json`) lists every column referencing a `blob_sha256` across Mail, Drive, Chat, Meet recordings, eDiscovery exports, Legal Holds, and Recovery uploads (any unclassified blob reference column fails CI).
   - **Two-phase Mark-and-Sweep with concurrent-upload race guard:**
     - *Phase 1 (Mark):* Marks blobs unreferenced across the manifest, older than `grace_window` (default ≥24 h), and free of active legal holds/retention/WORM as `reclaim_eligible_at = now()`.
     - *Phase 2 (Sweep):* After a second safety interval, acquires a **per-`sha256` transaction advisory lock**, re-verifies zero live references in `WorkerTx`, commits `status = 'purging'` (`active` → `reclaim_eligible` → `purging` → deleted), performs S3 DELETE, and deletes the row only if not reactivated. Any concurrent dedup uploader encountering `status = 'purging'` must wait/re-PUT to S3 before resetting `status = 'active'` — closing the concurrent-dedup-vs-GC data-loss race.
5. **Zero-data-loss expand–contract cutover.**
   - Run Mark-and-Sweep GC in shadow reconciliation mode against `blobs.ref_count = 0` first (alerting on any discrepancy) before dropping `ref_count` triggers and the column.
   - Route new internal enqueues to `WorkQueue` and drain legacy ad-hoc job tables (`eap_apply_jobs`, `bulk_role_jobs`, `notify_intents`, etc.) to empty before retiring them.

## Considered options

- **Mandatory Valkey or NATS broker for HA wakeup fanout:** Rejected for default deployments. Adds another stateful/operational dependency when batched content-free `pg_notify` bells already fan out natively across HA `setjoind` nodes; introducing a second adapter before measured saturation violates `codebase-design` seam discipline.
- **Fold `ScheduledAction` into `WorkQueue` as one table:** Rejected. `ScheduledAction` is user-facing cancelable/editable domain intent with its own audit log (`scheduled_action_log`); keeping it distinct preserves domain clarity while still delegating execution to `WorkQueue`/`WorkerSupervisor`.
- **Keep trigger-maintained `blobs.ref_count`:** Rejected. Hot-row lock contention on shared cross-user dedup blobs, fragile across DB restores/cascades, and silently unsafe whenever a new table omits a ref-count trigger.

## Consequences

- Eliminates silent WORM retention retry loss on restart and removes hot-row `blobs` lock contention on uploads/deletes.
- Multi-node HA `workers` scale and fail over cleanly via Postgres `SKIP LOCKED` leases with zero external broker dependency.
- Provides the durable outbox substrate that feeds `#530` ([ARCH-034](ARCH-034-two-tier-search-embedded-tantivy-and-ediscovery-completeness.md)).
