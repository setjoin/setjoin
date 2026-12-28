# PostgreSQL mint witness and Stage B fixtures

`MintAuthority` remains the stateless witness used by the
[pg principal constructors](../pg/DOX.md#cargo-feature-gating--static-isolation).
The [fixture guard](src/fixture_isolation.rs) allocates numeric IDs only.
It opens no connections, writes no rows and grants no authority.

## Fixture admission

1. Call `FixtureTarget::from_env()` before connecting. Both `TZ` and `PGTZ`
   must equal `UTC`. Only `TEST_DB_DSN` is read for the connection.
2. Connect using `target.dsn()` unchanged. Never log it. The guard accepts
   `postgres` and `postgresql` URLs for `localhost` or the IPv4 loopback
   address, with database name exactly `mailserver_test` or `setjoin_test`.
   An optional port must be in 1 through 65535. Optional user information
   permits only URI unreserved characters in each field. The only accepted
   query is `sslmode=disable`. Other forms fail closed.
3. Read `current_database()` and `current_setting('TimeZone')` from that
   session and pass both results to `target.into_allocator(...)`. Stop on
   query failure, a database mismatch or any session timezone other than
   `UTC`. The harness owns the disposable database and must use the same
   session for seeding. A local URL alone cannot establish server identity.

## Allocation

Share one allocator per isolated run. For tenant index `t` the block starts
at `1_000_000 + 2_000 * t`. The first 1,000 IDs are users and the next
1,000 are mailboxes. Each `allocate(t)` advances only that tenant and
returns a pair with `user_id != mailbox_id`. Exhaustion is permanent for
that tenant. Independent allocators repeat the same ranges, so concurrent
runs need separate databases.

The module's unit tests exercise admission and allocation without a live
database or process environment changes. The existing
[witness tests](tests/pg_mint_safety_e2e.rs) cover constructor visibility.
