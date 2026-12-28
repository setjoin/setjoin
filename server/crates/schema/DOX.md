# Embedded schema catalog (#354, #771)

The [SQL tree](../../../sql/AGENTS.md) supplies the migration catalog shared
by `mailctl schema` and `setjoind`. The build embeds every
`sql/dbschema/V*.sql` verbatim in contiguous numeric order beginning with
`V001__baseline.sql`. It rejects redirected files, duplicates and gaps.
The two role-provisioning passes come from `scripts/provision-roles.sql`.

[ERP schema invariants](src/erp_schema_invariants.rs) check 33 tables in order,
covering V030's three CompanyTx tables and the 30 business tables in V031 through V034.
Unit tests compare embedded migrations with SQL files and check forced RLS,
exact read policies, transaction binding and unconditional append-only guards
for stock moves, seal logs and `erp_intercompany_eliminations`. The
[CompanyTx matrix](../pg/tests/rls_full_matrix.rs) verifies company isolation
and direct write denial. The [V034 pgTAP test](../../../sql/tests/erp_phase2_migration_consolidation.pg)
asserts that membership revocation blocks reads and writes.

`BUILD_VERSION` comes from the workspace package version. `0.0.0` denotes an
unpublished build. `parse_calver` accepts canonical `YYYY.M.P` release strings
and returns a numeric `(u16, u8, u16)` tuple for ordering.

The build script rescans the SQL tree every invocation, including fixed-cwd
`--manifest-path` builds with a shared target and older checkout timestamps.
It tokenizes SQL to reject interior transaction control and computes byte
ranges for `migration_body`. V001 runs as a psql file in the matching source tree.
Forward DDL starts at V002. Hash the untouched `MIGRATIONS` bytes, including
any outer `BEGIN;` and `COMMIT;`. `compare_ledger` requires a nonempty
ascending prefix of that catalog. The shared ledger query also reads the
DDL-owner comment `setjoin.schema.v1.771` on `public.schema_migrations`.
Database admission rejects a missing or incompatible comment.

The [Stage B manifest guard](src/migration_manifest.rs) checks a proposed
history against an independently pinned, nonempty prefix. Both must match the
current tenant, owner, authorization generation and schema marker. Versions
start at one with no gaps, and positive Unix microsecond timestamps strictly
increase. Names must be nonblank. The guard checks SHA-256 spelling and
preserves pinned entries exactly. The host still verifies the SQL bytes.

The crate opens no database connections. The CLI applies pending migrations
through `setjoin-pg` and the server checks the compiled version before binding.
Installers and disposable database builders load all `sql/reducers/*.sql` with
`scripts/reload-reducers.sh`. Existing installations receive changed reducer
definitions through forward migrations.

Run `cargo test --locked -p setjoin-schema` in `server/` to compare embedded
bytes, migration order and provisioning sections with their source files.
The [generator tests](tests/migration_catalog.rs) exercise the build script
on isolated trees, including a redirected file and a numbered directory.
The shared-target probe builds two older checkouts offline in the order
`2 → 3 → 2`. Its [archive shard](../../DOX.md#parallel-full-lane-550) first
runs `cargo fetch --locked` for Linux x86_64 in the lane container. A cold
registry cannot supply the build script's dependencies from test binaries.
The `setjoind` test `suite_misc schema_refusal` exercises missing, ahead,
duplicate and wrong-generation ledgers. The isolated V002 and V003
[fixture migrations](tests/fixtures/) verify behind and gapped ledgers as
well as the real forward apply and retry contract. See the
[CLI rehearsal](../../bins/mailctl/DOX.md#schema-and-upgrade-rehearsals).
