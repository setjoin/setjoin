# Embedded schema catalog (#354)

The [SQL tree](../../../sql/AGENTS.md) supplies the migration catalog shared
by `mailctl schema` and `setjoind`. The build embeds every
`sql/dbschema/V*.sql` verbatim in ascending numeric version order. It rejects
redirected migration files so archived definitions cannot enter the catalog.
The two role-provisioning passes come from `scripts/provision-roles.sql`.

`BUILD_VERSION` comes from the workspace package version. `0.0.0` denotes an
unpublished build. `parse_calver` accepts canonical `YYYY.M.P` release strings
and returns a numeric `(u16, u8, u16)` tuple for ordering.

The build script rescans the SQL tree every invocation, including fixed-cwd
`--manifest-path` builds with a shared target and older checkout timestamps.
It tokenizes SQL to reject interior transaction control and computes byte
ranges for `migration_body`. V001 remains a psql bootstrap. Hash the untouched
`MIGRATIONS` bytes, including any outer `BEGIN;` and `COMMIT;`.
`compare_ledger` requires a nonempty sorted prefix of that catalog. At V340 it
contains 336 files, with historical gaps at 136, 228, 230 and 231.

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
The `setjoind` test `suite_misc schema_refusal` covers startup against both
older and newer schema versions.
