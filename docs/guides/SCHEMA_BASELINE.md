# Database baseline and forward delivery

## Which database can this binary open?

The [initial catalog](../../sql/dbschema/V001__baseline.sql) combines mail,
identity and authentication. The cut in [#771](https://github.com/setjoin/setjoin/issues/771)
starts a fresh installation lineage under [ARCH-007](../adr/ARCH-007-schema-baseline-collapse.md),
[ARCH-041](../adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md)
and [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md).

The database owner controls the comment `setjoin.schema.v1.771` on
`public.schema_migrations`. The CLI and service check the generation and
the ordered ledger together. A pre-cut V001, an empty ledger, a gap, a
duplicate or a version ahead of the binary fails admission. A behind
database requires the migration owner. The runtime requires the current
version before opening its listeners.

For an operator check, run the installed CLI against its configured database.

```bash
mailctl schema check --json
```

If the generation is missing or the version history is inconsistent, preserve
the original binaries, dumps, blobs and protected configuration. Inspect
the source environment before recovery. Do not relabel a database or edit
a ledger row by hand. No pre-cut release is an upgrade source. The signed
[2026.12.0 rehearsal](https://github.com/setjoin/setjoin/issues/778) belongs
to the previous V340 catalog. A post-cut release needs its own identity.

## Bootstrap order

1. Start with a fresh database, its dedicated cluster roles and a verified
   release tree. For an isolated development database use
   [the test loader](../../scripts/load-test-schema.sh). It recreates the
   named disposable database, so check the target before running it.
2. Load V001 as an actual psql file. Keep its adjacent `../reducers/`
   directory intact. The `\ir` paths resolve relative to the file. The
   authenticated inventory covers every included source. The Rust catalog
   keeps the original bytes for provenance and never executes a bootstrap
   as pending DDL.
3. The baseline restores structure and default rows before activating
   dependent triggers and foreign keys. It creates distinct deployment
   and timeline UUIDs for every installation and initializes the audit
   partitions needed for the installation month and the next month.
4. For a signed install the owner records V001 and its source digest in
   `schema_migration_evidence` in the same transaction. The fresh
   installer applies later steps in order, grants privileges on the
   bootstrap objects and reruns all canonical SQL
   through the [fixed-point loader](../../scripts/reload-reducers.sh).
   The final [role pass](../../scripts/provision-roles.sql) restores grants.
   Test fixtures are loaded only in the disposable test path.
5. [Signed package admission](../ref/TRANSACTIONAL_RELEASE.md) requires a
   complete match from V001 onward. A development bootstrap has no signed
   provenance. Its `setjoin.bootstrap.v2` identity grants no permission to
   adopt an unsigned tree.

## How to add a change

[V002](../../sql/dbschema/V002__atomic_overwrite_import.sql) delivers atomic
overwrite imports for Calendar and Contacts. Add the next consecutive
`VNNN__description.sql` file after the highest committed version.
Keep version numbers unique. A forward migration contains SQL suitable
for the caller's transaction and records its own version once. Leave out
psql directives and transaction control. Changes to reducer bodies and
seed data need forward delivery even when the canonical file is also
updated. Include the exact file digest and impact in the release review.
For a destructive change or major boundary, follow the
[upgrade runbook](UPGRADE.md) and verify a fresh recovery point before drain.

The [isolated forward test](../../scripts/ci/check-schema-fixture.sh) builds
a real CLI and PostgreSQL owner tests from a temporary copy with V002 and
V003 fixtures. These files live under the test tree. They never enter the
shipping catalog. The normal lane uses only the real migration files.

## Reproducing the cut

The [historical main](https://github.com/setjoin/setjoin/tree/2d008a3638f2397aa47d4c6f0a70f0ddad461797)
contains the 336 migrations through V340, 867 canonical reducer files and
the former archives. Its SQL Git tree is
`82eb7f40375641de578a43bad98741ffdcf5b606`. The earlier V335 to V340
upgrade was checked on the intact ledger. The approved input includes V336
updater retirement, V337 DLP ordering, V338 rules, V339 account state and
V340 mailbox trigger ownership, all merged in [#839](https://github.com/setjoin/setjoin/pull/839).

Use isolated checkouts and databases, the same server and pg_dump major
on each side, identical role provisioning, locale and timezone, and the
same fixture profile. In each checkout run the loader on a separate
disposable database and take a full `pg_dump --schema-only`. Compare
the bytes after the existing
[determinism normalization](../../scripts/guards/check-schema-determinism.sh).
Also compare ownership, ACLs and comments on the unnormalized dumps.
Apart from random psql restriction keys the only intentional catalog
difference is the generation comment. Retain comments on restore.
Time-based partitions can change between months. Rebuild both inputs at
the same cutoff and inspect any resulting difference.

The cut used a pristine PG17.12 dump. A separate scratch database traced
the full PostgreSQL signatures actually defined by reducer replay. All
1,363 such definitions were removed from the dump. Canonical dependencies
for checks, indexes, triggers, policies and grants load from the SQL
tree. The loader checks grants for recovery and approval routines before
replay so an incomplete bootstrap cannot be hidden by later loading.
The historical boolean expressions were reconstructed from the
original range and array checks to preserve the server's parse trees.
Explicit partition constraint names preserve PG18 catalog identity.

| Compared profile at the cut | Bytes on both sides | Normalized SHA-256 |
| --- | ---: | --- |
| PG17.12, pristine | 5,441,558 | `aa06bf623a161a7f262b8b9f187440f64485114bfa854075d5bbc3118a24e343` |
| PG18.7, pristine | 5,449,671 | `2cb5bcb4f77f5546008a41c1d0b3da2e0b8566fec1f2e5540fd6d391a4e55ce7` |
| PG17.12, test loader | 5,455,526 | `fc220c33a80e044625c2727f2eaa3ff67260156ead3799851b473f4b328168b9` |
| PG18.7, test loader | 5,464,326 | `aee736c8f1433a04d09a1c578c1f4b5a623a9a51f9e3de89630f8d8156d57405` |

The comparison also covered 21,384 rows across 34 seeded tables, 203
sequences, policies, trigger bindings, routine ownership and grants.
Installation-specific UUIDs and timestamps were checked separately.
The new ledger starts with version 1 and no historical evidence.
The [W6 record](../verification/2026-12-20-first-core-ga-w6.md) compares
this cut with the historical input and the first real V002 upgrade.
[#803](https://github.com/setjoin/setjoin/issues/803) remains open for the
signed first patch, rollback and isolated restore on the supported profile.
