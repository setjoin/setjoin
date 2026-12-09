# Work queue

The worker feature of `setjoin-workqueue` owns `WorkQueue`, `ScheduleStore` and `WorkHeartbeatGuard`. Gateway search, WORM arming and blob promotion hold one guard per active item.

The guard renews the worker's existing claim every third of the lease duration, with a minimum interval of one second. The heartbeat reducer checks the item ID, worker, generation and expiry. If it rejects the claim, the guard publishes its atomic loss flag and wakes its cancellation token. A database error leaves ownership unknown and the guard retries at the next interval. Dropping the guard stops the task. The item can then expire and a peer can reclaim it.

The PG17 integration tests in [work_queue.rs](tests/work_queue.rs) cover renewal, lease theft, guard disposal and recovery after an interrupted heartbeat.
