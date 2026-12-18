# Feature registry and focused architecture checks

This guide is the contributor contract for Setjoin's finite feature registry
and the Architecture Deepening Round 2 verification front door. Runtime policy
still belongs to reducers and the owning service; these tools derive and verify
contracts, they do not become a second source of business authority.

## Authority and rollout model

- The [typed catalog](../../server/crates/schema/src/feature_registry.rs)
  owns the switch keys, categories, defaults and compiled digest. Platform
  re-exports the same catalog. The latest versioned snapshot is
  [V334](../../server/crates/domains/platform/testdata/toggle/registry-v334.json).
- SQL observe mode permits inspection and audited cleanup of unknown keys.
  Enforce requires a matching digest and no unknown keys. Its write guard
  rejects unknown keys. Returning to observe permits cleanup during drift.
- [Strict startup](../../server/crates/boot/DOX.md#switch-registry-admission)
  rejects a stale digest or unknown keys in either mode. The
  [locked package check](../../server/crates/pg/DOX.md#package-registry-checks)
  requires a clean registry at source inspection and target verification.
  SQL observe mode does not bypass either check.

## Add or change a feature key

1. Define the key, typed metadata and default in the shared catalog.
   Dynamic suffixes require a finite, reviewed set of keys.
2. Add a new forward migration and a matching versioned snapshot. Preserve
   V183 and all subsequent published projections. Keep
   `sql/generated/feature_toggle_registry_current.sql` in sync with the
   classifier generated from the catalog. Verify the current SQL and compiled
   registry against the newest snapshot.
3. The [named build](../../deploy/packages/README.md#tagged-build) derives
   `registrySha256` from the tagged source. Verify the approved source and
   target digests with `mailctl`. [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)
   retired the separate updater.
4. Run the catalog, boot and admission tests from the repository root.

   ```bash
   cargo test --locked --manifest-path server/Cargo.toml -p setjoin-schema -p setjoin-platform -p setjoin-boot --lib
   ```

   Use an [isolated test cluster](TASK_EXECUTION_AND_CLEANUP.md) with
   `TEST_DB_DSN` set to the schema-loaded template and the required
   credentials. The owner test creates and removes its own databases.

   ```bash
   REQUIRE_DB=1 cargo test --locked --manifest-path server/Cargo.toml -p setjoin-pg --features operator --test suite_misc rls_preflight::
   ```

   Run [feature_toggle_registry.pg](../../sql/tests/feature_toggle_registry.pg)
   in the pgTAP lane for observe and enforce transitions, audited writes
   and cleanup. Retain the queue results for the affected migration.

## Five common architecture recipes

### Add a route

Register the operation in `server/crates/edge-contract/src/route_catalog.rs` and bind its adapter in `server/bins/setjoind/src/runtime/routes.rs`. For contractable HTTP routes, update the TypeSpec sources and run `npm run build` in `contracts/edge/`. Keep the OpenAPI document, Rust types and TypeScript client aligned.

```bash
bash scripts/ci/verify-architecture-r2.sh route
bash scripts/ci/verify-architecture-r2.sh route --self-test
```

Expected: byte-identical TypeSpec/OpenAPI 3.1/DTO alignment (`edge-contract-drift: PASS`) and monotonic coverage ratchet (`edge-contract-ratchet: PASS`). The self-test rejects drifted artifacts and uncovered contractable routes, then exits successfully.

### Add an app prefix

Edit only `RAIL_APPS` in `webmail/src/lib/nav/navConfig.ts`. Use an
exact segment prefix, add query/hash, near-prefix, absent-capability, Guest, and
zero-app tests, then run:

```bash
bash scripts/ci/verify-architecture-r2.sh app
```

### Add a worker launch

Start the worker through `launchWorker`; add its reviewed stop/drain semantics
to `worker_semantics.json` and update the AST-derived golden. Do not introduce a
second supervisor or bypass lifecycle registration with an uncoordinated `tokio::spawn(...)`.

```bash
bash scripts/ci/verify-architecture-r2.sh worker
```

### Add a feature key

Follow the versioned registry workflow above. A key is not complete until the
typed catalog, generated SQL, signed release compatibility, reducer/API/UI
behavior, and observe/enforce tests agree.

```bash
bash scripts/ci/verify-architecture-r2.sh registry
```

### Add a native bridge member

Change the TypeScript authority in
`webmail/src/lib/native/types.ts`, regenerate its deterministic
projection, implement the supported shell seams, and run the production
recorder checks:

```bash
node scripts/guards/native-contract-conformance.mjs --write
bash scripts/ci/verify-architecture-r2.sh native
```

The checker derives capabilities with the pinned TypeScript compiler and checks
actual Electron handler maps, Tauri command registration/rendered bridge JS,
and Harmony registration/proxy/shim use. Platform capability differences are
allowed; advertising an unsupported member is not.

## Front door, diagnostics, and timing evidence

```bash
bash scripts/ci/verify-architecture-r2.sh --doctor
bash scripts/ci/verify-architecture-r2.sh --help
bash scripts/ci/verify-architecture-r2.sh          # hermetic quick lane
bash scripts/ci/verify-architecture-r2.sh full     # DB + canonical deterministic gates
```

Each lane publishes a schema-versioned, hash-bound manifest atomically under
`test-results/architecture-r2/`. Failed or interrupted work never occupies a
passing pointer. The PR timing contract uses one warmup and five samples; the
scheduled/promotion gate uses two warmups and twenty samples with nearest-rank
p95. Both use the same validator and require each duration to stay within five
minutes (scheduled p95: sample 19 of 20) and planted diagnostics within 30
seconds.

```bash
bash scripts/ci/verify-architecture-r2.sh benchmark --class warm --samples 5 --warmup 1
bash scripts/guards/check-architecture-r2-dx-metrics.sh --require

bash scripts/ci/verify-architecture-r2.sh benchmark --class warm --samples 20 --warmup 2
```

Fingerprints contain toolchain/lock digests and coarse machine classes, never a
host name, user name, serial number, credential, or path outside the checkout.
Cold runs are a separate informational population and never mix with warm
evidence.

## Recovery from common failures

- Toggle registry drift: do not edit a historical artifact. Confirm the
  typed authority, generate the next unused migration locally, inspect it, and
  rerun the platform feature-registry snapshot test.
- Unknown keys or digest drift block strict admission. Inspect the installed
  registry against the approved release and use the audited
  `feature_toggle_delete_unknown` path for verified stale entries. Recheck
  the digest and inventory before retrying. Retain the failure evidence.
- `E_ARCH_R2_METRICS`: preserve the failed evidence, correct the named
  population/hash/threshold problem, and rerun the exact command in the error.
