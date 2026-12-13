# Blobs: receipts, protected audits and WORM retry qualification

See the [Blobs contract](DOX.md) for the storage and recovery routes.

## Foundation receipts and protected audits

The shared [executor contract](../../pg/DOX.md#rust-operation-receipts-257265)
owns V276's `rust_operation_receipts`, `ReceiptCommand` static family/command
labels, `run_receipted_command` and `lookup_command`. Every F16 mutator uses its
existing reducer name as command and `F16` as family. Record only successful
transaction attempts, including reducer no-ops; a new attempt has a new operation
ID. Failed decoding, receipt insertion or command execution rolls back together.
Unknown retains the original ID for authenticated lookup; never replay it.

Check the receipt separately from the scoped business rows. Assert the
response, committed state, audit, notifications and external operations
for every call, including repeats and failed attempts.

The gateway's request and worker executors bind `DB_ENCRYPTION_KEY` and
`AUDIT_HMAC_KEY` through the [named audit allowlist](../../pg/DOX.md#protected-audit-gucs).
The scoped executor attaches trusted configuration to the verified transaction
context and installs only those transaction-local settings. Request-controlled
SET/set_config stays refused; pool reuse cannot carry another transaction's key.
Recovery cleanup's `WorkerDatabase` also receives the trusted keys: its expiration
reducer writes a protected core audit before the separate batch-selection and
S3 phases. The [recovery worker test](../../../bins/setjoind/tests/recovery_worker.rs)
checks the protected V3 checksum as well as the cleanup result.

Use `setjoind` target `suite_blobs` for `attachment_transfer::`,
`blob_download::` and `blob_read_conditions::`. Run them on the
[isolated lane](../../../DOX.md#parallel-full-lane-550) with `REQUIRE_DB=1`
and distinct fixture, application, direct and worker connections.

## WORM retry handoff qualification (#419, #549, #551)

Wave 2.2 (`#549`) and Wave 2.4 (`#551`) replaced frozen Go's volatile process-local
retention ledger with the durable PostgreSQL `WorkQueue` (`blob.worm_arm`, enqueued
before `blob_upload_account`, fast-pathed inline after promote, and drained durably
across restarts by `WormArmConsumer` / `WorkerSupervisor`, with dead-letter visibility
in `worm_arm_dead_letters`).

[blob_retention_recorded](../../../bins/setjoind/tests/blob_retention_recorded.rs)
in `suite_serial_drain` drives a real PUT against a local S3 peer. It checks
staging, promotion, cleanup and governance retention for 30 days. Two
retention calls receive 403 before the third succeeds. Check the durable
queue and object state through the final drain.

Use `blob_upload::` in `suite_blobs` for HTTP and object operations,
`blob_cleanup_recorded::` in `suite_serial_drain` for worker effects and
`blob_cleanup_startup::` in `suite_misc` for startup. Compliance owns
[legal hold and release](../compliance/DOX.md#ediscovery-cases-and-message-holds).
F16 owns `PutObjectRetention`.
