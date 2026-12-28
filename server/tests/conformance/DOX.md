# Conformance fixture transaction boundaries

## Exchange four-client evidence (#1527, #1556)

[`exchange_4client_conformance::verify`](src/exchange_4client_conformance.rs)
checks the [v1 capture](../../../scripts/qualify/exchange_4client_scorecard.py)
as JSON or one complete SSE event. Supply the controller's independent pins
for the original bytes (including framing), tenant, candidate and tier.
Customer acceptance also needs the pinned receipt. Pass an explicit UTC clock
in `YYYY-MM-DDTHH:MM:SSZ` form. Each observation must be between zero and
seven days old inclusive and match its canonical payload SHA-256.

All 28 cells must be present once. The 21 Outlook observations must succeed.
The report lists the seven iOS Mail results separately. Synthetic results
stay synthetic. The [unit fixtures](src/exchange_4client_conformance/tests.rs)
simulate all tiers and provide no live-client evidence or release approval.

The Rust verifier and both offline Python validators require 24 distinct
revocation probe references per capture, including all six for iOS Mail
even when `client_observed` is false. Verify JSON and SSE cases from
`server/` with `cargo test --locked -p setjoin-conformance --lib exchange_4client_conformance`.
The [Exchange guard](../../../scripts/guards/check-exchange-4client.sh)
runs the Python evidence, scorecard and revocation self-tests in the
existing `scripts/run-guards.sh` lane using only synthetic fixtures.

## Live response and state assertions (#760)

Use [check](src/check.rs) for complete HTTP headers, wire length, JSON fields
and arrays. Build the expected committed state from the independent seed or
a pre-call query across all affected principals. Use `row_mut` for one
unique match and `same` to compare the full result. Subscribe before sending,
check the audit window and notifications after each call, and release the
fixture on failure. See the [admin user cases](../../bins/setjoind/tests/admin_identity.rs).

## Notification boundaries

Call [Db::listen](src/harness.rs) before the action under test. After PostgreSQL
acknowledges `LISTEN` on `DB_DIRECT_DSN`, a separate `DB_WORKER_DSN` connection
reads the last committed intent ID for that channel and closes. Standalone
fixtures without a worker use the fixture DSN for this read. Both credentials
must address the same disposable database. A denied or RLS-filtered read fails
setup. Only an unrestricted read of an empty channel starts at zero.

The three `harness::tests::notify_listener_*` cases use real connections.
Keep each exact name in both complementary filters in the
[lane profile](../../.config/nextest.toml) and in the
[archive smoke test](../../../scripts/ci/test-lane-nextest.py).
Leave the base database closed throughout the run.

Use `drain` with the fixture writer for in-process tests. It publishes later
intents in order and leaves earlier rows alone. Use `drain_raw` to check
notifications delivered by a running worker. Neither mode removes events
already delivered to the listener before checking them.

## Reducer concurrency races

`tests/reducer_concurrency.rs` opens independent `tokio_postgres` connections,
synchronizes them at a `tokio::sync::Barrier`, fires `tokio::join!` and asserts
no PostgreSQL `40P01` deadlock. The Notes cases (E03 / V012 / #999) cover C-01
stale-save conflict copy, C-02 same-key idempotent replay, C-03 concurrent
tree moves, C-04 concurrent create ordering and C-07 save-versus-delete
serialization against a disposable `REQUIRE_DB=1` database.

## Live DAV clients

Both [CalDAV](caldav/README.md) and [CardDAV](carddav/README.md) run against the
real gateway. Hosted workspace jobs use the [wheel lock](../../../scripts/ci/dav-clients.txt)
in an ephemeral Python 3.12 environment. Local runs can point
`SETJOIN_DAV_PYTHON` at a compatible interpreter. The client uses isolated
mode, so installing only on `PYTHONPATH` cannot supply these libraries.

Refresh the lock on Linux amd64 by downloading binary wheels for the pinned
caldav, aiohttp and vdirsyncer versions into an empty directory with Python
3.12 and `pip download --only-binary=:all:`. Record the exact version and
SHA-256 of every resolved wheel. Verify a clean installation with
`--require-hashes`, then run both binaries in full. A missing package fails
the run before any client requests and cannot count as a skipped test.

## Suite declarations and child processes

CI compares each suite's declared test modules with the groups in the
compiled test list. By default private modules contain cases and public
modules are shared helpers. Use `// precheck: cases` or `// precheck: helper`
on a declaration when its visibility serves a different purpose.

For a process fixture, follow `.env_clear()` with
`.envs(setjoin_conformance::coverage_env())`, including on direct CLI calls.
The [helper](src/lib.rs) forwards only the coverage lane's per-process
`LLVM_PROFILE_FILE`. `OwnedChild::spawn` and `CommandBootExt` handle this
centrally. Supply the fixture's own settings separately.

The nine agent end-to-end cases that start a host call
[`OwnedChild::finish_checked`](../../bins/setjoind/tests/common/host_fixture.rs)
while their peers and notification socket are live. Check for a successful
exit and one `STOPPING=1` datagram. Retain the result through fixture cleanup
so a failed shutdown cannot skip cleanup. Dropping a live child still forces
termination and waits for it.

## Live inputs

The [gateway](../../bins/setjoind/tests/) and [Auth](../../bins/auth/tests/)
own the scenarios, service calls and expected results. Keep test data here
only when it supplies an independent input or a peer. Examples include
signed tokens, certificates, MIME messages, authenticator challenges and
directory records. Do not capture a server response to regenerate an
expectation. Compare dynamic identifiers and timestamps against their sources.

- [JMAP](jmap/README.md) covers HTTP and WebSocket commands, push and events.
  [CalDAV](caldav/README.md) and [CardDAV](carddav/README.md) use live clients.
- [Identity](identity-login/README.md), [tokens](identity-token/README.md),
  [OIDC](identity-oidc/README.md), [RP](identity-rp/README.md),
  [SAML](identity-saml/README.md), [device trust](identity-device/README.md)
  and [guest invitations](identity-guest-invite/README.md) exercise the listeners.
  [MFA](identity-mfa/README.md), [push](identity-push/README.md)
  and [WebAuthn](identity-webauthn/README.md) cover factors.
- [Chat administration](chat/CASES.md), [channels](chat/CHANNELS.md),
  [members](chat-b/CASES.md), [workers](chat-b/WORKERS.md) and
  [exports](chat-compliance/CASES.md) use isolated principals. The URL budget
  case shares its listeners only within one sender comparison.
  [Compliance](compliance/CASES.md) and [retention](retention-audit/CASES.md)
  check authorized reads, audits and committed effects.
- The [spam model builder](spam-trainer/README.md) and
  [TLS fixtures](tlsfront/README.md) provide independent service inputs.
  [Policy cases](authzgates/evaluation-cases.json) supply inputs for
  [live evaluation](../../crates/domains/conditional-access/tests/evaluation_vectors.rs).

## Database setup and cleanup

Fixture identities have separate user and mailbox IDs and belong only to
their disposable database. Domain tests obtain a request `TxFactory` from
`harness::request_tx`. The host provides verified authority in production.
Both paths recheck access through authz.

`scripts/guards/check-conformance-future-dates.sh` scans these fixtures and
`server/{bins,crates}/*/tests` from today through the same calendar day in ten
years. Use relative dates for live validation. Pin an immutable sample as
`path @ YYYY-MM-DD` to retain its exception after that exact ISO date passes.
Pinned entries require their exact date. Unpinned entries require a date in
the scan window. Remove an entry when its fixture or required date is gone.

`src/fixture.rs::account` runs its domain, user, mailbox, tag, and seed message
inserts inside an explicit `BEGIN`/`COMMIT` transaction (`ROLLBACK` on error) so
mid-setup failures cannot leave partial rows behind.

`src/fixture.rs::remove` uses three separate PostgreSQL protocol calls: exact
append-only audit deletion with transaction-local replica mode; message deletion
committed on its own; atomic mailbox/user/domain deletion with normal FK cascades.
A `DELETE` followed by `BEGIN` in the same simple-query message belongs to that
transaction, so putting semicolons between them does not release partition locks.
Do not combine these calls. Do not suspend FK triggers for identity cleanup.

Run `cargo test -p setjoind --test suite_misc -- set_seen_db::` to exercise cleanup after both
actual COMMIT-loss outcomes. The full Rust lane must leave the assigned database
empty for the mailctl bootstrap test. Shared cluster lock settings stay unchanged.
