# Directory sync catalog runtime

The [catalog manager](../../worker-adapters/src/directory_sync_workers/catalog.rs) runs when `RUST_WORKERS_ON` selects `identity-source-runtime`. It reads active AD and LDAP sources on `DB_WORKER_DSN`. The source state controls eligibility. The former global identity-model flag was retired in #762.

## Reconciliation

Each source generation gets one worker. Its first cycle runs immediately. Subsequent cycles use `AD_SYNC_INTERVAL_MIN` or `LDAP_SYNC_INTERVAL_MIN`, each defaulting to 15 minutes. An observer notification wakes the manager when the catalog changes. A 30-second poll catches missed notifications.

Reconciliation builds new and changed generations, stops obsolete workers and starts the successfully built replacements. All workers being stopped share a five-second deadline. The manager signals all of them before joining any of them, then aborts stragglers. An interrupted cycle can resume its durable batch after the lease expires. The catalog tests cover eight stalled workers sharing one deadline.

An unreadable catalog fails initial startup. If a later reconciliation loses the authoritative catalog, it stops the managed workers. An invalid envelope, missing secret or client construction failure affects only that source. The old generation stops and the source records `last_failure_at` and `SOURCE_BUILD_FAILED`. Fetch errors, bind errors and blocked batches also update source health.

## Source configuration and effects

The host supplies the administrative identity decoder. It keeps the bind password out of debug output. The client connects to the configured host and port using LDAPS or StartTLS, applies the configured filter and reads the selected subject attribute. AD supports `objectGUID` and base64-encoded `msDS-ConsistencyGuid`. The [normalized sync worker](../../worker-adapters/src/directory_sync_workers/ldap_normalized.rs) uses the source's own key and reducers for leases, batches, application and completion. `catalog::probe` checks a configuration without starting a managed loop.

## Verification

Use the isolated PostgreSQL lane to run `setjoind --test identity_source_runtime` and the `identity_source_startup` module of `suite_misc`. The [runtime tests](../../../bins/setjoind/tests/identity_source_runtime.rs) use loopback directory peers and independent checks derived from the submitted attributes. They cover active and inactive catalogs, incremental cursors, directory and configuration errors, local user conflicts, applied links, quarantine, source health, sync logs, lease release, notifications, polling and generation changes.
