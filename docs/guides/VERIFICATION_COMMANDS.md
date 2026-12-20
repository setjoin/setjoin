# Verification command directory

Paths and commands below are relative to the repository root. Choose only the lane
relevant to the task and its required gates. Reuse valid unchanged evidence; this is a
catalog, not an instruction to run every command after every edit.

Run `bash scripts/verify-all.sh backup` for application backup, restore and
upgrade checks. Supply an explicit, disposable loopback `TEST_DB_DSN` with the
loaded schema and `max_locks_per_transaction >= 256`. The process tests replace
and restore the test schema. Record [separate cluster proof](RESTORE_REHEARSAL.md)
before claiming a working disaster recovery path.

## Review-boundary check discipline (owner 2026-09-23)

Model review is gated on machine checks, not the reverse. Before handing a change to
review, run the lanes this change actually touches: `quick` tier after each
small batch (format, lint, affected unit tests), `review` tier before model review
(required lint + types + build + affected integration/acceptance scenarios). Add
risk-specific verification — authz changes probe cross-tenant paths, migrations verify
rollback conditions, concurrency changes probe races and replays — never skipped for
the ones the change's risk makes relevant. Explicit tool failures are fixed by the
executor and re-run; after two failed fix rounds, escalate rather than iterate. Never
manufacture green by deleting assertions, skipping tests, weakening rules or swallowing
errors; legitimate gate-config changes are separate reviewed diffs. Exit 0 with
warnings is not a pass where the lane's threshold blocks on warnings, and a
configuration error is an evidence failure, not a clean result.

## Build and verification

- For a [development build](#development-build), use the locked Rust workspace and Webmail commands below.
- For a full source build, run `(cd webmail && npm ci)` first, then `bash scripts/ci/build.sh`. The script copies release binaries to `server/{setjoind,mailctl,asrbotd}` and only builds Webmail when `webmail/node_modules` exists. An explicit Webmail skip leaves the source installer without its required assets.
- For a local test run, start with the [focused protocol checks](#focused-protocol-checks) or select a lane with `bash scripts/verify-all.sh list`. The aggregate `scripts/test.sh` invokes the queue-only guard suite.
- Lint: `bash scripts/ci/lint.sh`
- Webmail (inside `webmail/`): `npm run check`, `npm run lint`, `npm run lint:css`, `npm run test:performance`, `npm run test` (use `npx vitest run --maxWorkers=2 --reporter=dot` on Windows hosts to prevent parallel cold-import starvation and 300 KB log truncation)
- Unified code quality: `bash scripts/ci/quality.sh doctor|fast|full|security`
- Quality catalog guard: `bash scripts/guards/check-quality-tool-catalog.sh --self-test`
- E2E: `bash scripts/dev/e2e.sh [imap|smtp|ldap]`
- First-boot E2E: `bash scripts/verify-all.sh onboarding` (disposable uninitialized DB)
- Complete verification matrix: `bash scripts/verify-all.sh list`; `all` runs deterministic local lanes and `extended` adds an explicitly bounded live browser origin.
- Browser lanes route through `scripts/ci/playwright-supported.sh`: supported hosts run locally, unsupported Linux fails closed unless an explicit loopback endpoint reaches a separate supported browser host; the exact-version container is diagnostic because it still shares the host kernel.
- From `webmail/`, run `npm run test:e2e:selftest` for [browser tooling, discovery and Chromium controls](../../webmail/e2e/DOX.md#local-stack-checks). On Linux run `bash scripts/guards/check-test-gate-wiring.sh --self-test` and `bash webmail/e2e/scripts/start-test-stack.test.sh` from the root.
- Check [review preparation](TASK_EXECUTION_AND_CLEANUP.md#prepare-a-review-brief) with `python3 scripts/dev/test-prepare-review-brief.py`. For [WSL exit handling](TASK_EXECUTION_AND_CLEANUP.md#local-wsl-checks), run `pwsh -NoProfile -File scripts/dev/run-wsl-check.test.ps1 -Distribution <distro>`.
- For the hosted six-phase browser run, follow [the coverage contract](../../webmail/e2e/COVERAGE.md#canonical-phases). Follow [offline nightly review](../../webmail/e2e/DOX.md#offline-nightly-review) for retained local reports. The [W0 verification record](../verification/2026-12-20-browser-complete-w0.md) separates scheduled results, manual runs and the administrator's decision.
- Fresh test DB: `bash scripts/load-test-schema.sh`
- For server archive staging on an isolated native host, see [the package builder and required inputs](../../deploy/packages/build.py) behind `scripts/deploy/package-server-release.sh`. Run `python3 scripts/deploy/test-package-server-release.py` against the assembled commit for its local contract. Staging does not publish or qualify the media.
- Toolchain-upgrade smoke: `bash scripts/deploy/post-upgrade-smoke.sh`
- Three-stack deployment rehearsal: `RUN_PREFIX=<unique> bash scripts/deploy/unified-deployment-readiness.sh provision`; use `resume-provision` only for its guarded pre-install retry path.
- Run affected standalone guards locally. The merge queue owns the complete guard suite and known-red ratchet.
- pgTAP suites: `bash scripts/ci/run-pgtap-lane.sh scripts/pgtap-known-red.txt -h HOST -p PORT -U USER -d DB` (the lane's `pgtap` job writes unified `sql/tests/*.pg` evidence to `test-results/pgtap/sql.tap`. Suites listed in `scripts/pgtap-known-red.txt` run and warn, and a listed suite that passes fails the ratchet)
- Hot-context guard: `bash scripts/guards/check-agent-context-budget.sh` and `bash scripts/guards/check-agent-docs.sh` (see [Agent and DOX link verification](#agent-and-dox-link-verification))
- Run `bash scripts/guards/check-server-rust.sh` for workspace tests, documentation tests, the standalone `bench-mark-read` package and static checks. Use `REQUIRE_DB=1` with disposable PostgreSQL 17 connections. Install the Rust LLVM tools component for coverage tests.
- Run `python3 scripts/ci/test-lane-shard-plan.py`, `python3 scripts/ci/test-merge-lane-shards.py` and `python3 scripts/ci/test-lane-coverage.py` to exercise native selector planning, actual JUnit and LLVM proof. The [hosted lane](../../.github/CI-RUNNERS.md#native-rust-evidence) uses `LANE_JOBS` for per-shard concurrency.
- Rust server full lane in parallel (#550): the `server-rust lane` workflow on GitHub-hosted
  runners (merge-queue entries: with batching on, only the batch head runs the lane; exceptions are a late arrival queued after the head had decided, which runs its own lane, and a waiter that reaches the 90-minute cap, which runs the full lane itself; manual dispatch: full lane plus coverage, sharded; `aggregate` is the
  required check; pull requests run only `pr-precheck.yml`, whose `aggregate` gates its `light` quick check and its `integration` job (selected `tests/*.rs` targets on the lane Postgres; selection self-test `python3 scripts/ci/precheck-integration.py selftest`); a push to `main` only refreshes caches, and a nightly 02:30 UTC run is the full-lane backstop), or locally `LANE_PG_PORT=<port> PGPASSWORD=<pw> bash scripts/ci/server-rust-parallel-lane.sh`
  (runs nextest with serial groups for docker/fixed-port/`/dev/shm` binaries; on a dev host `LANE_MODE=serial` is the serial fallback).
- Run `bash scripts/guards/check-upgrade-contracts.sh --self-test` and
  `bash scripts/guards/check-upgrade-contracts.sh` for package, handoff and
  retirement checks. Run `bash scripts/guards/check-rls-fail-closed-selftest.sh`
  for the fail-closed installer and CLI checks.
- Run `bash deploy/scripts/test-package-upgrade.sh` for private host fixtures.
  Repeat the [socket handoff probe](../../deploy/DOX.md#disposable-guest-verification)
  around real Debian and RPM transactions and manual activation. Retain separate
  OCI and offline delivery evidence.
- For socket activation, run `python3 scripts/deploy/test-gateway-systemd.py <built-setjoind>` and `python3 scripts/deploy/test-tls-front-systemd.py <built-setjoind>` on a disposable root/systemd host. They check listener ownership and queued HTTP and HTTPS requests during restarts. The guest needs an executable, writable `/opt` for disposable fixtures. Keep the normal mount options on `/run`.
- For the installer front door, run `bash deploy/scripts/test-install-front-door.sh [<built-setjoind>]`. Supply the binary to exercise the rendered configuration. Set `REQUIRE_SYSTEMD=1` to require the guest test.
- For local launch and cleanup behavior, run `bash scripts/dev/dev.test.sh`, `bash scripts/ci/cleanup-test-env.test.sh`, and `bash webmail/e2e/scripts/start-test-stack.test.sh`.
- Future-code test evidence: `docs/standards/AI_ASSISTED_TESTING.md`

The canonical core lane retains Rust/nextest results, verbose pgTAP/TAP, Vitest JSON, and
exact-case verdicts below the ignored `test-results/` trees. The explicit
browser lane additionally retains Playwright JSON, the mutable suite and
static-CSP origins separately, and Guest terminal-lifecycle screenshots.
The mutable suite also carries a deterministic Chinese mobile Guest-activation
pixel baseline with a bounded cross-runtime antialiasing tolerance.
Required named cases reject missing, skipped, failed, ambiguous, malformed, or
flaky-after-retry outcomes.

Xinchuang CI merge-gate evidence is retained for 14 days below
`$RUNNER_WORKSPACE/setjoin-ci-evidence/setjoin_setjoin/`; it does not consume
GitHub Actions artifact storage. Release packaging has a separate artifact
transport contract.

Reducer loading is deterministic fixed-point iteration. It retries forward references until no new file succeeds, then fails loudly with every survivor named. Do not restore `-- deps:` parsing or a manual two-pass wrapper.

## Development build

Use a clean checkout of the selected revision on Linux. Record
`git rev-parse HEAD` and `git status --short` before building. Install the
[toolchains](../standards/DEPENDENCIES.md) including a C compiler, Rust and
Cargo, Node 26 with npm, Bash, Python 3 and the `file` utility. Leave
`CARGO_TARGET_DIR` unset or use an absolute path. On WSL2 follow
[the ext4 and build-lock guidance](TASK_EXECUTION_AND_CLEANUP.md).
From the repository root, run this development check without installing services.

```bash
set -eu
(cd server && cargo build --locked -p setjoind -p setjoin-mailctl -p setjoin-asrbot)
(cd webmail && npm ci && npm run build)
(
  cd server
  for binary in setjoind mailctl asrbotd; do
    test -x "${CARGO_TARGET_DIR:-target}/debug/$binary"
    file "${CARGO_TARGET_DIR:-target}/debug/$binary"
  done
)
(source deploy/generated/unit-catalog.sh && check_setjoind_webmail webmail/build)
python3 scripts/deploy/test-systemd-render.py
bash deploy/scripts/test-install-front-door.sh "${CARGO_TARGET_DIR:-server/target}/debug/setjoind"
```

Check the executable format and architecture for all three files. The Webmail
check uses the installer’s validator for the HTML and matching build IDs.
The renderer
tests plain HTTP, native TLS and protocol socket templates without changing
systemd. The installer fixture starts the built server in HTTP-only mode on
loopback and checks health and an unknown route. Neither proves a privileged
installation, package handoff or recovery.
For offline builds with populated caches, set Cargo offline and use
`npm ci --offline --ignore-scripts --no-fund --no-audit` for dependency
installation. Run `npm run build` separately so the prebuild and postbuild
steps still run. If the pinned Meet model is unavailable, the optional blur
control stays hidden. For an installation follow [single-node setup](SINGLE_NODE_SETUP.md).

## Focused protocol checks

Run the relevant commands from `server/`. The first group uses library tests
and local TLS listeners. Check each test binary's count and named cases.
A successful exit with zero selected tests, a missing expected case, a skip,
an ignored case or a flaky retry fails verification.

```bash
cargo test --locked -p setjoin-auth -p setjoin-identity --lib
cargo test --locked -p setjoin-calendar --lib
cargo test --locked -p setjoin-imap --lib
cargo test --locked -p setjoin-smtp --lib
cargo test --locked -p setjoin-tls --test suite_serial_tls -- --test-threads=1
cargo test --locked -p setjoind --test suite_serial_platform -- --test-threads=1 migration_providers::ews_
```

For the following **database-backed** checks use **only** an exclusive
[disposable PostgreSQL 17 test clone](TASK_EXECUTION_AND_CLEANUP.md)
with the current test schema. These tests change fixtures. Configure
`TEST_DB_DSN`, `DB_DIRECT_DSN`, `DB_APP_DSN` and `DB_WORKER_DSN` for the same
clone. Keep the test owner's direct connection out of any installed service.
Start each command with a fresh clone and its matching environment.

```bash
export REQUIRE_DB=1
cargo test --locked -p setjoin-smtp --test suite_misc -- --test-threads=1 \
  secfix_inbound:: secfix_wave6a::implicit_tls_hides_starttls_satisfies_enforce_and_starttls_resets_ehlo
cargo test --locked -p setjoin-imap --test suite_misc -- --test-threads=1 \
  modseq_sync:: production_tls::
cargo test --locked -p setjoin-ldap --test suite_misc -- --test-threads=1 \
  listener::filter_ listener::people_ listener::compare_ listener::size_limit \
  listener::types_only listener::read_only_operations
cargo test --locked -p setjoind --test caldav --test carddav -- --test-threads=1 \
  get_success propfind_success report
```

For the IMAP membership UID assertions, set the libpq environment
(`PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE` and protected password) to an
exclusive test clone. Run from the **repository root** with Perl's TAP runner.

```bash
prove --exec 'psql -X -w -qAt -v ON_ERROR_STOP=1 -f' sql/tests/imap_membership_uid.pg
```

The EWS cases use a loopback HTTPS peer. [Live Exchange qualification](M365_MIGRATION.md#live-run-status) remains separate.
The SMTP cases use fixture DNS for SPF, DKIM and DMARC and exercise a TLS
upgrade. The IMAP cases exercise synchronization and TLS. LDAP covers filters,
scope, comparisons and result limits. DAV covers mounted reads and reports.
For full client exchanges see [CalDAV](../../server/tests/conformance/caldav/README.md)
and [CardDAV](../../server/tests/conformance/carddav/README.md). These need
the pinned Python clients. Use the [full server lane](#build-and-verification)
for the broader workspace and live database coverage.

### Push ECIES and WORM retention checks

For [push challenge ECIES](../standards/PUSH_ECIES_CONTRACT.md) and
[WORM retention](../compliance/WORM_COMPLIANCE.md), run the commands below from
the **repository root**.

The [native push tests](../../clients/rust/guard-core/tests/ecdh_golden.rs)
decrypt the archived vector and reject a modified tag. The
[retention unit tests](../../server/crates/domains/blobs/src/retention.rs)
cover disabled mode, invalid input, default retention days and timestamp bounds.
Neither command needs a database.

```bash
(cd clients && cargo test --locked -p guard-core --test ecdh_golden)
(cd server && cargo test --locked -p setjoin-blobs --lib -- retention::tests::)
```

For each server integration command, use a **different**
[disposable PostgreSQL 17 clone](TASK_EXECUTION_AND_CLEANUP.md) with the four
test connections configured as above. Never use an operator database.

The [push delivery tests](../../server/bins/auth/tests/push_delivery.rs)
check the archived vector with an independent decoder. The login test runs the
Rust authentication handler in process with a test device and covers encryption,
signed approval and polling. It does not contact a push provider.

```bash
export REQUIRE_DB=1
(cd server && cargo test --locked -p setjoin-auth --test suite_misc -- --test-threads=1 push_delivery::)
```

Switch to the second clone before running the
[upload retention tests](../../server/bins/setjoind/tests/blob_upload.rs).
They check governance and compliance retention on the canonical key and a
pending retry after a refusal. The worker and real storage provider are
outside this check.

```bash
export REQUIRE_DB=1
(cd server && cargo test --locked -p setjoind --test suite_blobs -- --test-threads=1 blob_upload::worm_)
```

### Development run on 2026-12-17

[Main at 3ae8ca5b](https://github.com/setjoin/setjoin/tree/3ae8ca5bdececc6b849022c4b845a61415af1fe1)
built on WSL2 Ubuntu 26.04.1 x86_64 with Rust 1.99.0 and Node 26.8.1.
The three debug binaries were x86-64 ELF files. The Webmail artifact check,
socket renderer and loopback installer check passed. Each database command
used its own PostgreSQL 17.12 clone.

| Selection | Passed |
|---|---:|
| Auth and identity libraries | 37 + 33 |
| Calendar, IMAP and SMTP libraries | 41 + 17 + 31 |
| TLS and local EWS fixtures | 9 + 5 |
| SMTP, IMAP and LDAP integration tests | 9 + 7 + 19 |
| CalDAV and CardDAV | 18 combined |
| Native push vectors and in-process delivery | 2 + 2 |
| Retention configuration and upload | 2 + 3 |
| IMAP membership UID pgTAP assertions | 20 |

All 235 selected Rust tests and 20 SQL assertions passed without skips or
retries. This development run leaves signed media and target-platform
qualification to [#778](https://github.com/setjoin/setjoin/issues/778) and
[#803](https://github.com/setjoin/setjoin/issues/803).

### Development run on 2026-12-16

A clean archive of [6bb40717](https://github.com/setjoin/setjoin/commit/6bb40717b15395775d6cbcfddb97b080d40c919c)
on WSL2 Ubuntu 26.04.1 x86_64 used Rust 1.99.0, Node 26.8.1 and npm 11.19.0
with offline caches. The development build produced x86-64 ELF binaries
`setjoind`, `mailctl` and `asrbotd`, plus Webmail HTML, version and static
representation metadata. The optional Meet blur model was unavailable offline.
The socket renderer and loopback installer fixture passed.

| Selection above | Passed |
|---|---:|
| Auth and identity libraries | 37 + 32 |
| Calendar, IMAP and SMTP libraries | 24 + 17 + 31 |
| TLS and local EWS fixtures | 9 + 5 |
| SMTP, IMAP and LDAP with PostgreSQL 17.12 | 9 + 7 + 19 |
| CalDAV and CardDAV with PostgreSQL 17.12 | 15 + 3 |
| IMAP membership UID pgTAP assertions | 20 |

The database-backed tests used separate clones of a fresh V338 test database.
All 208 selected Rust cases and 20 SQL assertions passed with no skips or
retries. The counts describe this revision only. The run did not install
signed media, bootstrap a real administrator or test PgBouncer and SeaweedFS
on the [first Core GA profile](SINGLE_NODE_SETUP.md). Retain those checks
under [#778](https://github.com/setjoin/setjoin/issues/778) and
[#801](https://github.com/setjoin/setjoin/issues/801) for
[final qualification](https://github.com/setjoin/setjoin/issues/803).

## Agent and DOX link verification

`bash scripts/guards/check-agent-docs.sh` runs `check-agent-context-budget.sh` and then `scripts/guards/check-agent-docs.py` offline against two coverage tiers:

- **Mandatory tier (never baselined):** active `AGENTS.md` / `*/AGENTS.md` rails, `CONTRIBUTING.md`, `docs/agents/*.md`, `docs/guides/TASK_EXECUTION_AND_CLEANUP.md`, `docs/guides/VERIFICATION_COMMANDS.md`, and incoming links targeting `AGENTS.md#<anchor>` from live Markdown. Any missing target or unresolved GitHub heading anchor fails immediately.
- **Expanded DOX tier (regression-baselined):** active `DOX.md` / `*.DOX.md` documents plus incoming links targeting `DOX.md`, `*.DOX.md`, or bare `AGENTS.md` from live Markdown. Pre-existing issues present at the comparison commit are reported separately without masking newly introduced errors (including replacing an old failure with a new one or duplicating a pre-existing failure); pass `--show-preexisting` to list them or `--no-base` for strict zero-debt checking.

Links inside inline code, fenced code blocks, external URI schemes, `retired-docs:` citations, `docs/archive/`, `handover*`, and generated/dependency trees are excluded.

Comparison base selection (in priority order):
1. `--no-base` (disables baseline comparison; every expanded failure fails).
2. Explicit `--base <rev>` or `CHECK_AGENT_DOCS_BASE=<rev>`.
3. Auto-detected `git merge-base <cand> HEAD` across `LANE_QC_BASE=<rev>`, `origin/$GITHUB_BASE_REF`, `$GITHUB_BASE_REF` (from `GITHUB_BASE_REF=<branch>`), `origin/main`, and `main` (which matches CI workflows that check out with `fetch-depth: 0` and run `scripts/ci/quick-check.sh` or `scripts/run-guards.sh`).

If no comparison commit resolves (missing ref, shallow clone without `main`, or unborn `HEAD`), the check fails explicitly instead of passing silently.

Windows vs. Linux execution notes:
- Local links must use POSIX `/` separators; backslashes fail on all platforms, and case mismatches fail even on case-insensitive Windows NTFS filesystems to match Linux CI.
- On Windows, run guards from Git Bash (`C:\Program Files\Git\bin\bash.exe`). `check-agent-docs.sh` resolves `python3`, `python`, or `py -3` (`>= 3.9`) so the Windows Store `python3.exe` alias does not block execution; unmodified sibling guards that invoke bare `python3` require a real `python3` binary earlier in `PATH`.
