# AI-assisted testing and verification

Status: mandatory, enforced
Effective: 2026-07-22
Evidence background: `retired-docs:superpowers/research/2026-07-22-ai-generated-code-testing-standards.md`

## Purpose

AI-authored code does not get a weaker correctness bar, and a universal 100%
line-coverage target does not make it correct. Setjoin requires complete,
traceable evidence for shipped behavior and risk while using structural
coverage as one signal among several.

This standard applies to every new or changed behavior. Legacy gaps are
measured and ratcheted; they are not silently declared covered and do not need
to be backfilled in one change.

## Required evidence

Every shipped acceptance criterion must have one of:

1. an automated merge-blocking test;
2. an explicit release-blocking environment test;
3. a time-bounded exception with an owner, independent approver, reason,
   tracking reference, and expiry date.

An inventory entry is not evidence by itself. A claimed automated test counts
only when its owning lane executes it and the result is available to the gate.
A missing, errored, or unexpectedly skipped required test is a failure.

Critical boundaries include authentication, authorization, tenancy and account
scope, secrets, destructive operations, migrations, backup/restore, durable
queues, revocation, and security-policy enforcement. A change to one of these
must enumerate the applicable success, denial, cross-tenant, retry,
idempotency, recovery, and rollback obligations. “Not applicable” is a review
decision, not an omitted row.

## Gate classes

### Merge-blocking

Merge gates run on every applicable pull request, fail closed, and require only
repository-controlled or localhost dependencies. Missing tooling is an error
with an installation instruction, never a successful skip.

The default merge evidence is:

- structural guards and their planted-violation self-tests (including
  `scripts/guards/check-rust-unwrap-ratchet.sh`,
  `scripts/guards/check-proptest-admission.sh`, and
  `scripts/guards/check-sql-fk-partition-hygiene.sh`);
- complete pgTAP reducer suites against a freshly loaded disposable database;
- Webmail type checking, ESLint ratchets (`webmail/eslint-ratchets.mjs`,
  `eslint-plugin-playwright`, zero-baseline `route-raw-fetch`), and Vitest
  token/spacing/coverage thresholds (`spacing-lint.test.ts`);
- deterministic `proptest` parser suites and promoted `mod fuzz_regressions`
  cases across untrusted-input parser boundaries (`server/crates/*/src/proptest_test.rs`,
  `server/bins/auth/src/proptest_test.rs`);
- host-runnable Rust workspace unit, integration, multi-connection `tokio::join!`
  reducer concurrency tests (`server/tests/conformance/tests/reducer_concurrency.rs`),
  and recorded-oracle tests (`REQUIRE_DB=1`) plus client tests in their owning
  lanes;
- dependency and vulnerability checks according to the existing gate contract.

### Release-blocking

Browser journeys, protocol containers, native-device lanes, real restore and
restart rehearsals, performance checks, and production-policy exercises may
require an explicit environment. They do not block every commit, but they must
run before the affected release. An unavailable environment is reported as
not-run and can never be presented as a pass.

The release record names the origin/device/environment, input boundary,
observable result, and retained artifact. Production credentials, customer
data, and production mutation are not implied by this standard.

## Coverage policy

### Requirements and invariants

- Target 100% traceability from shipped acceptance criteria to real evidence.
- Target 100% evidence for every applicable critical invariant and failure
  obligation.
- A skipped or missing required test does not satisfy either target.

### Structural coverage

- Preserve measured global coverage as a no-regression ratchet.
- New or changed testable code targets at least 90% changed-line coverage.
- Narrow pure logic targets 99% when the remaining branches are deterministic
  and testable.
- Critical decision code targets 90–100% of the structural measure the language
  actually provides, plus explicit adversarial tests for important branches.

The 90% changed-code threshold applies to both Webmail and the Rust server
(`server/crates/`, `server/bins/`), with 95% required for configured critical
paths. Both reporters (`scripts/ci/report-changed-coverage.mjs` for Webmail;
`scripts/ci/report-rust-changed-coverage.py` for Rust) use
`git diff --find-renames`, count executable changed lines rather than whole-file
age, ignore deleted lines, compare `HEAD` with the merge-base of the configured
base revision, include untracked production source as wholly new code, and fail
closed when source maps, `llvm-cov` segments/profiles, or file attribution are
missing. Webmail maps V8 statement spans back through source maps; Rust maps
merged `llvm-cov export --format=text` segment or LCOV line hits against changed
production lines (excluding `#[cfg(test)]` blocks) and evaluates untracked
`.rs` files in scope. Generated output (`server/crates/edge-contract/src/generated.rs`),
explicit process-exec compatibility shims (`server/bins/setjoind/src/shim_exec.rs`,
`server/bins/setjoind/src/bin/setjoin-*-shim.rs`), and test/mutant harnesses
require narrow, documented mechanical exclusions (`config/rust-coverage-exclusions.json`,
`docs/verification/changed-coverage-exclusions.json`) applied before the
denominator is computed.

LLVM source-based coverage (`-C instrument-coverage` / `llvm-cov`) measures
executed lines and regions rather than full branch combinations in all builds.
Critical Rust branches therefore require named behavioral and recorded-oracle
cases even when changed-line coverage is high.

PL/pgSQL coverage currently means reducer/requirement/error-path pgTAP evidence,
not an invented line percentage. Line-level SQL coverage may become a separate
ratchet only after a stable measurement tool is deployed and baselined.

### Current Webmail baseline

`npm run test:coverage` is a local and remote merge gate. The measured
2026-07-23 baseline is 83.20% statements, 70.00% branches, 82.67% functions,
and 84.80% lines. `vite.config.js` explicitly includes every
`src/**/*.{js,ts,svelte}` file so never-imported production files remain in the
denominator, and enforces floors of 80% statements, 70%
branches, 80% functions, and 82% lines. The small margin absorbs source-map and
supported Node patch-level rounding without hiding a material regression.
Raising a threshold requires a fresh measured baseline; lowering one requires
an explicit review and rationale.

### Rust changed-line coverage posture (post-Go, ARCH-031)

After Go server deletion ([ARCH-031](../adr/ARCH-031-go-is-deleted.md)), the
retired Go coverage floors and per-module rules are replaced by the Rust
changed-line coverage gate (`scripts/ci/report-rust-changed-coverage.py` and
`config/rust-coverage-exclusions.json`), targeting 90% standard and 95%
critical-path (`server/crates/authz/**`, `server/crates/pg/**`,
`server/crates/threat/**`, `server/crates/domains/identity/**`,
`server/bins/auth/**`) changed-line coverage over merged per-shard `llvm-cov`
exports (`scripts/ci/export-rust-shard-coverage.py` in
`.github/workflows/server-rust-lane.yml`). Non-`merge_group` runs (`schedule`,
`workflow_dispatch`) run in calibrated `report` mode and retain
`results/rust-changed-coverage.json`, while `merge_group` runs enforce the
90%/95% thresholds (`--mode enforce --fail-missing`). These structural gates
are a ratchet and not a substitute for exact named behavioral evidence at
critical boundaries.

## Test effectiveness

For a critical guard, prove that the test detects removal or bypass of the
guard. Prefer a targeted planted violation, dependency fault, or controlled
fault-injection seam in the merge lane. Whole-module mutation tools belong in a
scheduled audit lane unless their runtime and determinism are demonstrated.

Do not mutate production source in place during a gate. A self-test operates on
a copy, fixture, injected dependency, or generated mutant and must prove the
detector turns red before its green verdict is trusted.

## Independent oracle

Tests must cite or derive from an authority independent of the implementation:
a specification, ADR, protocol reference, security invariant, incident, or
independent review. The same coding agent reading its own implementation is not
the sole authority for critical behavior.

Critical tests record their authority in the nearest test contract, test
comment, or owning DOX. Human or independent model review remains a process
control and does not replace executable evidence.

## Feature/test contracts

The machine-readable registry is
`docs/verification/feature-test-contracts.json`. Its validator is
`scripts/check-feature-test-contracts.sh`.

`docs/verification/required-test-evidence.json` separately pins the required
requirement and evidence IDs. `scripts/guards/check-required-test-evidence.sh` rejects
silent deletion, renaming, or duplication of those IDs, so shrinking the
feature registry cannot make an obligation disappear unnoticed.

The registry is enforced. An `enforced` entry may claim
a structural guard that:

- is auto-discovered by `scripts/run-guards.sh`;
- has a planted-violation self-test;
- contains the referenced selector;
- fails closed in local and remote CI.

It may also claim an exact result-bound test when a self-tested adapter matches
the registry's suite and test id against a retained machine report and fails on
missing, ambiguous, skipped, failed, malformed, absent, or flaky-after-retry
results. Live result bindings cover Vitest JSON, verbose pgTAP/TAP,
and Playwright JSON (alongside JUnit, `adequacy-receipt.json`, and
`rust-coverage.json` in the sharded Rust lane). Each binding names its `merge`
or `release` gate class; Rust shard artifacts and pgTAP reports are retained by
CI for 14 days (30 days for merged lane results), while the explicit browser
lane retains the mutable suite's explicit origin separately from the isolated
static-CSP origin, JSON verdicts, failure traces/screenshots, and Guest
terminal-state screenshots under `webmail/test-results/`.

This restriction is deliberate: merely pointing at a Rust, Vitest, pgTAP, or
Playwright file does not prove that a named case executed or was not skipped.
Only exact result-bound cases may be `enforced`; broader file-only claims remain
`planned` until a machine report and owning lane prove their outcomes.

Each enforced requirement declares obligations and evidence that covers every
obligation, or a governed exception. Duplicate ids, missing files/selectors,
uncovered obligations, stale/expired exceptions, absolute/out-of-root paths,
and unknown schema fields fail the guard.

## Time windows and normalisation

- A test that depends on a wall-clock window (second, minute, TTL, rate-limit bucket) pins or
  aligns the window and asserts the stored window did not change. Elapsed-time assertions use
  the real limit, never a guessed duration. Examples: push approval `issued_at` against the
  120 s challenge; `chat_send_counters` per-minute window.
- Normalisation and redaction validate a value before masking it. Relabelling (for example, a
  concurrent winner) touches only the expected values and asserts they are present.

## Exceptions

An exception contains all of:

- accountable owner;
- independent approver different from the owner;
- concrete reason and bounded risk;
- tracking issue or plan;
- expiry date.

Expired exceptions fail CI. Permanent exclusions belong in a language/tool
configuration with a durable rationale; they are not renewable exception rows.

## Rollout

1. **Enforced now:** global Webmail floors (`vite.config.js`), Webmail 90%/95%
   changed-line coverage enforcement (`report-changed-coverage.mjs`), and Rust
   90%/95% changed-line coverage over sharded `llvm-cov` exports
   (`report-rust-changed-coverage.py`: calibrated `report` mode on manual/nightly
   runs, `enforce` mode on `merge_group`). Structural wiring and the contract
   registry fail closed locally and in remote CI.
2. **Exact evidence now:** Vitest, Rust nextest/adequacy, pgTAP, and Playwright
   emit retained machine
   results and exact registry bindings are enforced in their owning merge or
   release lanes. Adapter self-tests plant skipped, missing, malformed, ambiguous,
   and flaky failures. Changed-code self-tests cover rename/new-path attribution,
   source-map/file absence, exclusions, thresholds, and deleted-only diffs.
3. **Scheduled assurance:** non-blocking weekly bug-hunting campaigns in
   `.github/workflows/weekly-assurance.yml` (`cargo-fuzz`, `cargo-mutants`,
   Schemathesis, and synthetic-volume Postgres `EXPLAIN` audits), alongside
   browser/native/recovery, performance, and security release evidence.

### Scheduled assurance campaigns (non-blocking)

`.github/workflows/weekly-assurance.yml` runs on a weekly `schedule` (`cron`) and
`workflow_dispatch` on GitHub-hosted `ubuntu-24.04` runners, retains structured
reports/artifacts for 14 days, and posts concise tables to `$GITHUB_STEP_SUMMARY`
without blocking pull requests or `merge_group`:

1. **Parser fuzzing (`cargo-fuzz`):** bounded runs over the standalone
   `server/fuzz/` workspace (`mime_parsers`, `certificates_pem`,
   `calendar_ics_rrule`, `contracts_wire`, `smtp_smime`, `saml_acs`) seeded from
   `server/fuzz/corpus/<target>/`. Any crash artifact is minimized via
   `cargo +nightly fuzz tmin`, promoted into a permanent deterministic `#[test]`
   under `mod fuzz_regressions` in the owning crate's `src/proptest_test.rs`
   (see `server/fuzz/README.md`), and fixed fail-closed.
2. **Mutation testing (`cargo-mutants`):** bounded mutation audit over
   `setjoin-authz`, `setjoin-contracts`, and `setjoin-db` (`--lib`) summarizing
   caught, missed, timeout, and unviable mutants.
3. **Stateful OpenAPI fuzzing (`schemathesis`):** bounded runs against
   `contracts/edge/openapi/edge.v1.yaml` on a disposable `postgres:17` +
   `setjoin-auth` + `setjoin-server` stack verifying status-code, content-type,
   5xx-freedom, and response-schema conformance.
4. **Synthetic-volume PostgreSQL `EXPLAIN` audit (`scripts/ci/explain-audit.py`):**
   seeds synthetic rows (`ANALYZE`) into a disposable PostgreSQL 17 database and
   verifies partition pruning and index usage (zero unexpected `Seq Scan`) across
   all 7 partitioned tables (`messages`, `audit_log`, `auth_attempts`,
   `mailbox_audit_log`, `message_tags`, `message_trace`, `login_events`), backed
   by deterministic unit tests in `scripts/ci/test-explain-audit.py`.

Repository files can define and exercise checks, but required-check settings on
the hosting platform are an external administrative action and must be verified
separately.
