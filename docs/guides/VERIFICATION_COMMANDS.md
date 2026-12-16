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

- Build: `bash scripts/ci/build.sh` (builds Rust binaries `setjoind`, `mailctl`, optional `asrbotd` and webmail)
- Test: `bash scripts/test.sh` (runs Rust server tests, pgTAP, and webmail Vitest)
- Lint: `bash scripts/ci/lint.sh`
- Webmail (inside `webmail/`): `npm run check`, `npm run lint`, `npm run lint:css`, `npm run test:performance`, `npm run test` (use `npx vitest run --maxWorkers=2 --reporter=dot` on Windows hosts to prevent parallel cold-import starvation and 300 KB log truncation)
- Unified code quality: `bash scripts/ci/quality.sh doctor|fast|full|security`
- Quality catalog guard: `bash scripts/guards/check-quality-tool-catalog.sh --self-test`
- E2E: `bash scripts/dev/e2e.sh [imap|smtp|ldap]`
- First-boot E2E: `bash scripts/verify-all.sh onboarding` (disposable uninitialized DB)
- Complete verification matrix: `bash scripts/verify-all.sh list`; `all` runs deterministic local lanes and `extended` adds an explicitly bounded live browser origin.
- Browser lanes route through `scripts/ci/playwright-supported.sh`: supported hosts run locally, unsupported Linux fails closed unless an explicit loopback endpoint reaches a separate supported browser host; the exact-version container is diagnostic because it still shares the host kernel.
- Fresh test DB: `bash scripts/load-test-schema.sh`
- Server archive staging (no publishing): `scripts/deploy/package-server-release.sh` (stages Rust `setjoind`, `mailctl`, optional `asrbotd` and webmail); contract test `python3 scripts/deploy/test-package-server-release.py`
- Toolchain-upgrade smoke: `bash scripts/deploy/post-upgrade-smoke.sh`
- Three-stack deployment rehearsal: `RUN_PREFIX=<unique> bash scripts/deploy/unified-deployment-readiness.sh provision`; use `resume-provision` only for its guarded pre-install retry path.
- Structural guards: `bash scripts/run-guards-selftest.sh && bash scripts/run-guards.sh --known-red scripts/guards-known-red.txt` (the lane's `guards` job; plain `run-guards.sh` treats every red guard as failure)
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
- For socket activation, run `python3 scripts/deploy/test-gateway-systemd.py <built-setjoind>` and `python3 scripts/deploy/test-tls-front-systemd.py <built-setjoind>` on a disposable root/systemd host. They check listener ownership and queued HTTP and HTTPS requests during restarts.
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

