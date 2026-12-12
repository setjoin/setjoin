# Feature registry and focused architecture checks

This guide is the contributor contract for Setjoin's finite feature registry
and the Architecture Deepening Round 2 verification front door. Runtime policy
still belongs to reducers and the owning service; these tools derive and verify
contracts, they do not become a second source of business authority.

## Authority and rollout model

- `server/crates/domains/platform/src/registry_data.rs` owns the sorted feature-toggle catalog and finite authentication-provider catalog (provider-specific feature keys are derived from it); versioned registry snapshots live in `server/crates/domains/platform/testdata/toggle/`.
- `sql/generated/feature_toggle_registry_current.sql` is generated
  classifier input. Never edit it by hand.
- V183 introduced the database registry state, reducer-authoritative SET,
  unknown-only DELETE, observe/enforce transitions, audit, trigger fence, and
  notification. V183 and `registry-v183.json` are immutable.
- Observe preserves the historical runtime behavior of retained unknown rows so
  a rolling deployment can be inspected and cleaned. Enforce ignores unknown
  rows and rejects new unknown writes. Moving to enforce requires the installed
  digest to match and the unknown-row count to be zero; returning to observe
  remains available even under digest skew.
- Releases targeting schema 183 or later carry the signed
  `feature_registry` contract. The updater checks it before host mutation,
  after migrations, and after rollback. Enforce cannot cross a digest change;
  an observe rollout must name compatible rollback digests.

## Add or change a feature key

1. Add a typed constant and exactly one default to the sorted catalog in
   `server/crates/domains/platform/src/registry_data.rs` and update the
   versioned snapshot under `server/crates/domains/platform/testdata/toggle/`.
   Do not pass a raw key to feature checks; dynamic suffix families must first
   be reduced to a reviewed finite source.
2. Find the next unused schema migration number. Never reuse or edit V183 (or
   another committed registry projection).
3. From `server/`, run the typed registry tests and generate/verify the SQL
   classifier projection against `V311`:

   ```bash
   cargo test --locked -p setjoin-schema -p setjoin-platform --lib
   ```

   Update `server/crates/schema/src/feature_registry.rs`, the versioned snapshot
   under `server/crates/domains/platform/testdata/toggle/`, the new forward
   migration, and `sql/generated/feature_toggle_registry_current.sql`.
   CI never mutates checked-in files during `--locked` checks.
4. Update the signed release draft's `feature_registry.catalog_digest` and its
   sorted `compatible_modes`. When the digest changes in observe mode, include
   the installed/rollback cohort digest in
   `compatible_rollback_digests`. Do not claim enforce compatibility across a
   digest change.
5. Run:

   ```bash
   cargo test --locked -p setjoin-platform registry_matches_newest_snapshot
   bash scripts/ci/verify-architecture-r2.sh registry
   bash scripts/ci/verify-architecture-r2.sh full
   ```

`--check` verifies every versioned migration/snapshot checksum and requires the
latest snapshot, generated SQL, and latest migration to match the compiled
catalog. The DB lane proves known/unknown writes, audit/NOTIFY, both cutover race
orders, N-1 handler behavior, updater preflight/post-commit/rollback, and the
digest-independent observe rollback. An intentionally deleted unknown row is
not resurrected by rollback.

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
- `feature registry release contract differs`: return the database to observe
  if needed; use a target/rollback cohort whose signed digest/mode declarations
  match the live state. Never bypass updater preflight.
- `unknown_rows`: remove or register every reported row through the audited
  admin flow before enforce.
- `E_ARCH_R2_METRICS`: preserve the failed evidence, correct the named
  population/hash/threshold problem, and rerun the exact command in the error.
