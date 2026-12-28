# Work queue

The worker feature of `setjoin-workqueue` owns `WorkQueue`, `ScheduleStore` and `WorkHeartbeatGuard`. Gateway search, WORM arming and blob promotion hold one guard per active item.

The guard renews the worker's existing claim every third of the lease duration, with a minimum interval of one second. The heartbeat reducer checks the item ID, worker, generation and expiry. If it rejects the claim, the guard publishes its atomic loss flag and wakes its cancellation token. A database error leaves ownership unknown and the guard retries at the next interval. Dropping the guard stops the task. The item can then expire and a peer can reclaim it.

The PG17 integration tests in [work_queue.rs](tests/work_queue.rs) cover renewal, lease theft, guard disposal and recovery after an interrupted heartbeat.

## Stage B transactional outbox

[`outbox::OutboxGuard`](src/outbox.rs) models a single committed work item without I/O.
PostgreSQL still owns uniqueness, durable claims and atomic settlement. This module
does not change the existing enqueue reducers or enable a worker.

- Supply authenticated tenant, owner, originator and grant generation with the original
  confirmed receipt. For duplicate enqueues, compare the scoped kind, key and JSON
  against the original inside the transaction. Reject conflicts before commit.
  Keys contain 1–256 visible ASCII bytes. The original retry policy stays fixed.
- Use one trusted clock in whole seconds. Claims last 1–300 seconds, exclusive of
  expiry. Each consecutive generation consumes one of 1–100 attempts, including
  crashes. An uncharged release or missing claim history falls outside this guard.
- At dispatch, independently re-read the live claim and originator's permission for
  the destination. Only matching evidence from the dispatch second permits the send
  callback to start egress. Persist a pause on missing, stale or denied authority.
  Receivers must deduplicate retries by the stable scoped key.
- Settle with the same live lease or reclaim the matching expired lease. Poison,
  exhausted failures and final expiry yield a single immutable handoff. Persist it
  with removal of the active row in the same transaction.

[Unit tests](src/outbox/tests.rs) cover replay conflicts, lease theft, revocation,
expiry, retry limits, terminal transitions and diagnostic redaction.
