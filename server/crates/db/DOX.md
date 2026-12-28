# setjoin-db

This crate makes driver-free decisions. [Transaction lifecycle](src/lifecycle.rs)
tracks commit observations, quarantine and scoped recovery. The
[PostgreSQL driver](../pg/DOX.md) owns actual connections and transactions.

## Stage B pool guard

Construct [PoolGuard](src/pool_guard.rs) from all three resolved credentials
before admission and again on rotation. Supply the effective login and a
nonzero opaque equality tag for each credential. A trusted resolver must reject
missing material and use one keyed derivation over the resolved secret alone.
Equal material must give equal tags across logins, endpoints and DSN spellings.
Keep tags out of logs. Errors identify only the failed check and pool names.

| Source | Login | BYPASSRLS | Stage B statements |
| --- | --- | --- | --- |
| `DB_DSN` | `setjoin_app` | No | Static SELECT |
| `DB_DIRECT_DSN` | Dedicated listener | No | LISTEN, UNLISTEN, payload-free NOTIFY |
| `DB_WORKER_DSN` | `setjoin_worker` | Yes | Static SELECT |

The listener uses a distinct lowercase ASCII identifier of up to 63 bytes.
The guard excludes the owner, postgres and roles with the reserved `pg_` prefix.
Reuse of any login or credential tag blocks admission.

Before each dispatch, call `check_query` with the connection's original tag,
the exact statement and fresh observations from the same pinned backend.
Fail closed on missing or undecodable facts. Both `session_user` and
`current_user` must match. Superusers and owners of forced-RLS tables,
including through membership, are refused. Both `default_transaction_read_only`
and `transaction_read_only` must be true and `TimeZone` must be exactly `UTC`.

Use reviewed, parameterized statements. The conservative lexical check rejects
multiple statements, comments, role changes (including `SET ROLE` in literals)
and session control. Reads exclude double quotes and backslashes. The guard
cannot verify function effects, ownership predicates or backend state by itself.
It does not install a runtime hook or change existing write capabilities.

[Unit tests](src/pool_guard/tests.rs) cover pairwise credential reuse, role
drift, stale connections after rotation, session settings and SQL admission.
