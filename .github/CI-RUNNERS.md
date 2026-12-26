# CI runners and labels

Every workflow runs on GitHub-hosted runners. `scripts/guards/check-workflow-log-hygiene.sh`
(run by `scripts/run-guards.sh`) fails on any `self-hosted` mention outside a comment.

## Where jobs run

| Label | Used by |
|---|---|
| `ubuntu-24.04` | webmail, browser-complete, clients, rust-floor (x86_64 on push, LoongArch by request), meet-renderer-qualification |
| `ubuntu-24.04-arm` | rust-floor (ARM64 by request) |

`webmail.yml` runs svelte-check and the Vitest coverage ratchet on `webmail/**` changes
(pull_request, push to main, manual). `clients.yml` runs path-filtered host-runnable `clients/`
Rust workspace tests/clippy, Electron typecheck/build/Vitest/patch-cadence, and native/MAM/supply-chain
conformance guards on `clients/**` and shared contract changes (pull_request, push to main, manual). The server-rust lane's
`guards` job runs the structural guards previously covered by the retired Xinchuang
workflow (#142). Run individual guards locally.

## Browser Complete

GitHub [uses the same required check names for PRs and merge groups](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue#configuring-continuous-integration-ci-workflows-for-merge-queues).
The [administrator decision](https://github.com/setjoin/setjoin/issues/707#issuecomment-8082802261)
calls for both `aggregate` and `browser-complete` from GitHub Actions on `main`.

| Event | Source of `browser-complete` | Evidence |
|---|---|---|
| `pull_request` | [PR pre-check](workflows/pr-precheck.yml) | Node 26.13.1 runs the browser evidence tests with synthetic inputs. |
| `merge_group` | [Browser Complete E2E](workflows/browser-complete.yml) | All [six phases](../webmail/e2e/COVERAGE.md#canonical-phases) run on the queue SHA (Node 26.13.1, Rust 1.101.0). |

Both paths run without file filters. An older PR missing the new check needs
a synchronize or reopen event. Verify both contexts and their GitHub Actions
source in the active `main` ruleset and branch protection. On the queue SHA,
check the event, job result and artifact for the same run and attempt.
A PR pass alone cannot establish a six-phase result. Nightly and manual runs
use a distinct job name and retain their own evidence.

## Client dependency checks

The [Clients workflow](workflows/clients.yml) prepares cargo-deny 0.19.0
in a job-local directory using the repository checksum. The next step
runs the [client licence guard](../scripts/guards/check-clients-licenses.sh)
with `--self-test` and `--require-tools`. Missing Python `tomllib`, an
unexpected cargo-deny version or a rejected licence or source fails CI.
Changes to the installer or the shared server allow-list also trigger the job.

## First Core GA server builds

[Server qualification](../docs/design/release-maturity-and-first-ga-boundary.md#server-platform-profiles)
starts with Ubuntu 24.04 LTS x86_64. For matching pushes to main and default manual
runs, [Rust floor builds](workflows/rust-floor.yml) checks all workspace binaries
against glibc 2.28 on x86_64. The shared build, ELF and smoke harness tests run
on that host. A floor build checks binary compatibility. Installation, upgrade
and recovery with signed artifacts are separate [#803](https://github.com/setjoin/setjoin/issues/803) obligations.

For a later platform review, select `include_beta` when dispatching the workflow
manually. This adds ARM64 with glibc 2.28 and LoongArch with a glibc 2.36 sysroot
and QEMU smoke test. Changes confined to the LoongArch image definitions or its
smoke adapter use this manual path. The workflow runs outside PR and merge queue
checks. It does not grant a platform support claim.

## Rules

- Pin the image (`ubuntu-24.04`, not `ubuntu-latest`) so an image bump is a reviewed change.
- No workflow publishes releases yet; release builds and owner-side signing are planned
  separately. No job holds signing material.
- Fork pull requests get a read-only token and no secrets; jobs that run on
  `pull_request` must not need secrets.

## Weekly database plans

The PostgreSQL job of [Weekly Assurance](workflows/weekly-assurance.yml)
uses the [lane service](actions/lane-setup/action.yml) and its pinned
PostgreSQL 17 image with pgTAP. Package access is read-only. The job
loads a new disposable test database on the runner loopback interface.
Its cleanup verifies the run, attempt and container label before stopping
and removing the recorded database container.

The [audit](../scripts/ci/explain-audit.py) requests 5,000 synthetic rows
per table by default. Manual inputs accept 1 to 50,000. A very small
sample can legitimately fail the index checks. With `--skip-seed`, the
count is the requested size and the caller supplies a prepared test
database. Every lookup must find data. Keep the existing UTC month bounds,
expected partition and index checks. Only the JSON and Markdown reports
are uploaded for 14 days. A failed setup supplies no passing evidence.

## Log hygiene

Steps print tool versions only (`rustc --version`, `node --version`), never environment or
host dumps (`env`, `printenv`, `go env`, `set -x`, `docker info`, `uname -a`, `ip addr`).
The same guard enforces this.

## server-rust lane (GitHub-hosted)

`.github/workflows/server-rust-lane.yml` (its `pgtap` job runs all `sql/tests/*.pg` suites and its `guards` job runs `scripts/run-guards.sh --known-red scripts/guards-known-red.txt`; both gate `aggregate`) runs only on GitHub-hosted `ubuntu-latest` runners (no
self-hosted label) and, on the `main` merge queue, runs the FULL lane on `merge_group` and `workflow_dispatch`.
Each queue entry has its own run. Without batching (the default) every entry runs the full lane on its own commit.
The roots job also builds a separate V001–V003 schema fixture from a disposable
snapshot and exercises real CLI application and signed rollback under the
restricted database owner. Its result is required for the roots job to pass.
With `LANE_QUEUE_BATCHING=1` (repo variable) and the ruleset on HEADGREEN, the `queue` job lets the entry with no
later queued entry (the batch head) run the full lane on its commit, which contains every earlier entry, while each
entry with a later queued entry waits: its run stays in progress, its queue job polls every 60 s and runs no lane.
Later means a queue branch whose commit descends from the entry's commit (`git for-each-ref --contains` over a
`--filter=tree:0` fetch of the public repo; anonymous). The name suffix is logged as a cross-check only.
A later ref whose merge_group lane run is completed with a conclusion other than `success` does not count: GitHub
keeps a failed entry's ref queued under HEADGREEN, which held the earlier entries until CAP in the live pilot
(2026-11-17). The `queue` job asks the Actions API for that (one curl child per later sha, `actions: read`, the only API call
of the queue job; `server/DOX.md#parallel-full-lane-550`). Unknown answers keep the ref later.
Timing: SETTLE 120 s before the first decision, CAP 5400 s (90 min); no git or API call starts at or after the CAP, and the
worst-case I/O of one poll is 255 s (git 180 s, plus up to five run lookups of 15 s), and each subprocess checks the deadline first.
The ancestry fetch is `--depth 6` (the ruleset's batch of 5 plus one); a shallow miss means head, never an untested merge. The queue job
times out at 110 min (6600 s), above CAP + 255 s + 300 s of setup (5955 s). The 255 s is enforced by subprocess kills: each git call and each API lookup is a child run by `subprocess.run` with a timeout, and the child is killed at it. A per-socket urlopen timeout would not bound a trickling response.
Worst case for one entry: SETTLE + CAP + the lane. Any ls-remote or fetch error waits, and at the CAP the entry runs the
full lane itself: slower, never unsafe. A late arrival (queued after the head had already decided) runs its own lane. A waiter holds one hosted runner (up to four
while a head runs). A `gone` entry (its branch left the queue) runs nothing and its `aggregate` is red, with the summary
"nothing ran; not a test pass"; the red sits on a commit nothing reads. A check_response_timeout (360 min) overrun
ejects the entry, which fails closed. Every waiter keeps `aggregate` pending until it ends, never green. Intermediate
commits of a batch are not tested one by one: the batch tip's lane is their test. The nightly full lane is the backstop.
Rollback and rollout: `server/DOX.md#parallel-full-lane-550`.
A push to `main` only refreshes the cache (`build`; no tests, summary
"cache refresh only, no tests"), and a nightly `schedule` (02:30 UTC) runs the full lane plus coverage as the backstop,
skipping cleanly when main has no commit in the last 26 hours. On `pull_request` the Rust checks come from `.github/workflows/pr-precheck.yml`
(jobs `light` = `scripts/ci/quick-check.sh` and `integration` = the changed packages' integration tests selected by
`scripts/ci/precheck-integration.py`, gated by a job also named `aggregate`). The rows above do not apply to either. Images come from `ghcr.io/setjoin` as pinned
in `.github/ci/images.lock`. See `server/DOX.md#parallel-full-lane-550`.

`run-guards.sh --known-red FILE` tolerates the guards named in `scripts/guards-known-red.txt` (each with an
issue reference, today #348): they still run and warn. The allowlist only shrinks: a listed guard that
passes fails the run until its line is removed; a name with no guard file is an error.
`scripts/run-guards-selftest.sh` proves these cases and runs before the guards in the job;
`scripts/guards/check-test-gate-wiring.sh` asserts the job and its `aggregate` requirement.

## quick check (agent branches)

`.github/workflows/quick-check.yml` is one `ubuntu-latest` job (pinned lane image, `scripts/ci/quick-check.sh`) on `workflow_dispatch` only (`packages`, `tests`; pull requests get the same script from `pr-precheck.yml`): `cargo clippy --all-targets` (errors fail, lints are warnings) + `cargo test --lib` for changed packages, cheap guards, rustfmt on added files.
It uses one hosted runner. The merge queue runs the full Rust lane on the batch head when batching is on.

## PR pre-check (`pr-precheck.yml`)

On each PR update `light`, `integration` and the independent [browser tooling check](#browser-complete) run in parallel.
The Rust gate `aggregate` requires both `light` and `integration` to succeed. `integration` ends at once
when no `server/` file other than `*.md` changed. Otherwise `scripts/ci/precheck-integration.py plan` selects test targets
(rule in its docstring, fixtures in `selftest`, which runs first in the job): every `tests/*.rs` target of each changed
package and of its normal/build reverse dependents when there are at most 5 of them; for `setjoind` and
`setjoin-auth` only targets whose test file changed or names a changed test helper or fixture, or whose name matches a
changed path. A change to a module imported by a standalone test selects that entire binary.
The precheck follows direct and indirect uses of shared helpers. In consolidated suites, it
treats private modules as test groups and public modules as helpers by default. For exceptions, put
`// precheck: cases` or `// precheck: helper` after the module declaration. The archive build verifies
the groups against the unfiltered nextest list. Above the caps of 30 and 20, only changed or referencing
test files run. The job selects nothing for changes to
`server/Cargo.toml`, `Cargo.lock` or `rust-toolchain*`. It runs selected tests through
`scripts/ci/server-rust-parallel-lane.sh` with `SERVER_RUST_STAGES=workspace` and `SERVER_RUST_NEXTEST_SELECT` on the lane
Postgres (`REQUIRE_DB=1`, skip markers, ignored and zero tests red), restoring the `lane` cargo cache
without saving. The integration test step is capped at 30 minutes (job 45; an auth-domain selection of ~2000 tests needs ~5 min build + ~16 min tests + teardown); hitting the cap is red. The merge queue runs every workspace test, documentation tests, the standalone benchmark
and changed-line coverage. A filtered PR result cannot qualify a full run.

## Native Rust evidence

The build job archives the instrumented workspace and publishes its unfiltered nextest
list. The planner checks all binary IDs, test names, ignored flags, filter statuses and
counts. It assigns each full selector to one nonempty shard in stable SHA-256 order.
A manual dispatch can select 1–12 shards (8 by default) and the default concurrency is
four tests per shard. A manual filter runs only the debug job.

Each shard executes its generated filter against the archive on a dedicated PostgreSQL 17
host. Test processes receive separate database clones or reset slots. Generated serial
groups protect fixed ports, shared volumes and container names. The guard verifies
the nextest run ID, successful libtest output, exact JUnit membership and totals.
Unassigned tests in nextest's filtered summary are expected. An ignored, failed, skipped,
duplicated or retried assignment fails the lane. The coverage wrapper publishes one
sparse profile for every passing selector. The exporter requires the exact profile set
and all archived executable paths before merging profiles and validating LLVM segments.

The roots job runs a two-shard workspace fixture using the pinned nextest image.
It checks coverage of a child executable and verifies that a missing case fails the lane.
The aggregate recomputes assignments from the downloaded list,
checks completion and log evidence for roots and each shard, and verifies JUnit and
coverage digests against the source SHA, run and attempt. Rerun all jobs together
because partial reruns mix attempts. The aggregate checks Rust changed-line coverage
only after verifying those exports. Merge groups enforce 90% overall and 95% on
critical paths. Nightly and manual full lanes report the same measures. Missing
coverage fails every full run. A changed production file with functions needs
at least one mapped line after the shard results are combined. Empty file records
and gap-only segments leave the file unattributed. A mapped line with zero
hits counts as a missed line.

GitHub retains the archive for one day, debug output for seven days, and the list,
roots, shard and pgTAP artifacts for 14 days. The combined `lane-results-<sha>`
artifact retains the list, job evidence and changed-line report for 30 days.
