# Worker adapters

[setjoind](../../bins/setjoind/DOX.md) selects, validates and schedules work. This crate supplies the worker supervisor, leased jobs, queue consumers and concrete adapters for storage, delivery, backup, directory synchronization and maintenance. Domain decisions and request admission stay with the corresponding owner.

Use only the verified worker pool for cross-tenant work. The schedule runner renews claims while jobs run. Hold the job's fence through the final write and surface both lease loss and uncertain commits. Do not acquire a privileged request connection or create a second listener hub. Validate configuration before binding and launch work after the host's bind checks.

Complete a legacy trigger only after a committed read confirms the job is absent or terminal. A failed commit or an unreadable status leaves the trigger retryable.

Verify `suite_serial_drain`, `worker_supervisor` and worker lifecycle cases in `setjoind` against disposable PostgreSQL. Run `check-worker-supervisor.sh` and `check-rust-family-isolation.py` after changing these bindings.
