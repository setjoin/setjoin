# WorkQueue & Schedule Leases (`setjoin-workqueue`, #548/#549/#681)

Owning implementation: `src/`.

## Purpose

Durable PostgreSQL `WorkQueue` (`FOR UPDATE SKIP LOCKED`), distributed
`worker_schedules` lease store (`ScheduleStore`), dead-letter inspection/replay
(`operator`), and lease-fenced worker heartbeat guard (`WorkHeartbeatGuard`).

## Feature isolation

- Default features (`[]`): domain-safe only (`enqueue_app_in_mailbox_tx`,
  `enqueue_app_in_user_tx`, `collect_stats`, `BackoffPolicy`,
  `truncate_utf8_bytes`). Exposes zero `WorkerPool` or `WorkerTx` types.
- `worker` feature: enables `setjoin-pg/worker-pool`, `WorkQueue`,
  `WorkHeartbeatGuard`, `WorkScheduledActionConsumer`, and `ScheduleStore`.
  Strictly restricted to composition roots (`setjoind`, `setjoin-workqueue`; retired `setjoin-gateway` removed) by `scripts/guards/check-rust-family-isolation.py`.
- `operator` feature: enables `OperatorConnection`-based DLQ inspection/replay
  helpers for `setjoin-mailctl`.

## `WorkHeartbeatGuard` (#681)

- Spawned per leased work item (`WorkHeartbeatGuard::spawn` or
  `spawn_with_interval`); extends the lease via `WorkQueue::heartbeat` on a
  `lease_secs / 3` cadence.
- Exposes `lease_lost_flag()`, `is_lease_lost()`, and `cancel_token() ->
  &CancellationToken`: when `heartbeat` returns `Ok(false)` (lease expired or
  reclaimed by another worker), sets `lease_lost` (`Ordering::Release`) and
  cancels `cancel_token()` so workers halt side effects before publishing state.
- Aborts the background task on `Drop` without cancelling `cancel_token()`.

## Verification

- `cargo test --locked -p setjoin-workqueue --all-features -- --test-threads=1`
  (with `REQUIRE_DB=1` and disposable DSNs; covers concurrent `SKIP LOCKED`
  claims, `max_concurrency`, `claim_generation` fencing, DLQ, `ListenHub`
  wakeup bells, and `WorkHeartbeatGuard` lease-loss cancellation).
