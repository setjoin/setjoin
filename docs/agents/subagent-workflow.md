# Subagent workflow & agent governance

Canonical operating contract for orchestrating, delegating, planning, reviewing, and maintaining agent work in Setjoin. The latest owner instruction wins.

## Precedence, authority & isolation

- **Precedence:** system/developer/user instructions win first, then root `/AGENTS.md`, then the nearest applicable child `AGENTS.md`. A child may add stricter local rules but may never weaken root safety contracts.
- **Root-only authority:** the root session is the orchestrator and may delegate useful, independent work without per-use approval. Credentials, git commits, explicit-SHA pushes to feature branches (never push `main` or force-push), PRs, merges, deployments, destructive actions, production changes, issue tracking, integration, final verification, and ship/owner decisions remain root-only.
- **Physical & logical isolation:**
  - Read-only delegates receive a minimal tool allowlist and a bounded dossier; they may use the current checkout only when they cannot mutate state.
  - Parallel writers/runners own disjoint paths inside root-controlled isolated worktrees (one writer per worktree); serialize tickets touching overlapping files. Workers never touch production or git metadata outside their worktree.
  - Review sessions are fresh per module; never share the authoring session or carry one module's conversation history, assumptions, or tool permissions into another.
- **Harness-level model selection:** models are selected by the active harness/UI rather than hardcoded in repo rules. Prompt-enforced `bypassPermissions` is not policy. External agent runtimes, SDKs, and CLI lifecycles are tooling references only; Setjoin implements no third-party agent protocol unless a separate approved plan says so.
- **Execution & cleanup:** execution hosts, mandatory CI, evidence reuse, dirty-worktree preservation, DOX closeout, and root-owned resource cleanup follow [TASK_EXECUTION_AND_CLEANUP.md](../guides/TASK_EXECUTION_AND_CLEANUP.md). Record task-specific temporary paths, processes, containers, images, and volumes before launch; clean only owned resources and retain evidence/caches with a recorded reason.
- **External project isolation:** external project addresses, accounts, credentials, deployment details, and release-state facts do not authorize Setjoin access.

## Preconditions by touched path

Apply every matching precondition before coding and before reporting ready:

- **When touching `auth/tokens`, `tenant isolation/ACL`, `crypto/keys/signing`, `user-data delete/move`, `migrations`, `data egress`, `production`, or concurrency/protocol design:** write a short `PLAN.md` (threats, invariant, failure cases—full quota, old/large data, mid-run restart, concurrency—abusable inputs, upgrade path, and required tests; keep `PLAN.md` out of commits) and pass a **fresh read-only plan review** before coding. Reviewer cases become required tests.
- **When touching `server/`:** run Rust toolchain, clippy, family-isolation, and unwrap-ratchet checks (`bash scripts/guards/check-server-rust.sh`, `bash scripts/guards/check-rust-unwrap-ratchet.sh`); format added and touched Rust files via `bash scripts/ci/fmt-added.sh --touched` / `--touched --check` (never run workspace-wide `cargo fmt`).
- **When touching `sql/`:** run reducer, caller, schema, and xinchuang guards (`bash scripts/guards/check-audit-coverage.sh`, `bash scripts/guards/check-app-notify.sh`, `bash scripts/guards/check-reducer-error-codes.sh`, `bash scripts/guards/check-bz-codes.sh`, `bash scripts/guards/check-bz-code-coverage.sh`, `bash scripts/guards/check-reducer-upgrade-delivery.sh`, `bash scripts/guards/check-account-scope.sh`, `bash scripts/guards/check-xinchuang-matrix.sh`).
- **When touching `contracts/edge/` or `server/crates/edge-contract/`:** run `bash scripts/guards/check-edge-contract-drift.sh`, `bash scripts/guards/check-edge-contract-ratchet.sh`, and `bash scripts/guards/check-openapi-proc-macro-ban.sh`; when `webmail/src/lib/edge/schema.d.ts` changes, also run `npm run check` in `webmail/`.
- **When touching `**/AGENTS.md` or `docs/agents/*.md`:** run `bash scripts/guards/check-agent-context-budget.sh`, `bash scripts/guards/check-agent-docs.sh`, and `bash scripts/guards/check-dox-deleted-crates.sh`.
- **When touching the native Rust test lane**, run the [selector, JUnit and coverage checks](../guides/VERIFICATION_COMMANDS.md#build-and-verification) and `bash scripts/guards/check-test-gate-wiring.sh --self-test`.

## Risk areas & stop rule

- **Record & `HOLD` rule:** repo files are the system of record for durable decisions and evidence, not chat transcripts. Missing, malformed, or truncated required checks or reviews remain `HOLD` and are never converted into a pass.
- **Stop rule:** after at most **two correction cycles per stage**, reassess remaining findings: continue safe authorized corrections or isolate the next bounded unit; escalate material user decisions or unavailable irreplaceable evidence as a named `HOLD`. Never repeat an unchanged review to seek a better score.
- **Investigation & stalls:** investigate unknown causes read-only first. Cap stalled runs (~30 min) by writing `PROGRESS.md` and escalating.

## Builds, guards & tests

- **CI-first:** run builds and tests on GitHub-hosted runners (`pr-precheck.yml` `aggregate` on PRs; `server-rust lane` on merge queue; manual `gh workflow run quick-check.yml -R setjoin/setjoin --ref <branch>` without a PR).
- **Local Rust:** compile and run targeted tests locally when a Linux/WSL2 toolchain + PG17 is provisioned (prefer `-p <crate>` / `--lib`; see [TASK_EXECUTION_AND_CLEANUP.md](../guides/TASK_EXECUTION_AND_CLEANUP.md#windows--wsl2-hosts)); otherwise fall back to `rustfmt` + CI precheck.
- **Standalone guards:** PR pre-check omits merge-queue `guards`, so run `SERVER_RUST_STAGES=static RUN_GUARDS_JOBS=4 bash scripts/run-guards.sh --no-db --known-red scripts/guards-known-red.txt` and the path-matched guards above before opening a PR.
- Search open issues and branches before fixing a failing test.
- **Flake rule:** rerun a failing test alone (passes = flake, file + re-gate once; fails twice = real failure).

## Pre-report checklist & review gate

Separate mechanically verified checks from semantic reviewer judgment:

- **Execution-verifiable predicates** (must be proven by commands/CI, never assumed):
  - Pinned counts, affected guards (`scripts/run-guards.sh --no-db` / path guards), and targeted tests (`cargo test`, `pgTAP`, `vitest`) ran and passed with zero skips.
  - Zero cleanup leaks verified (no temp files, stray background processes, or untracked artifacts left behind).
  - Zero weakened assertions or unratcheted unwrap/expect/panic regressions (`check-rust-unwrap-ratchet.sh`).
  - Export/copy/squash file lists match `git ls-tree -r` of the source commit.
- **Semantic diff predicates** (require fresh human/LLM reviewer judgment; not proven by guards alone):
  - Transaction error paths and rollback behavior remain fail-closed with no partial success.
  - Scope/ownership logic uses authenticated authority (`R1`–`R4`) with zero wrong-scope reads or writes.
  - Caller audit completed via `git grep` before any deletion or rename; no merge-resolution loss.
  - Prose and DOX contracts reflect actual runtime behavior; any `"bounded"` or `"unlikely"` caveats are treated as defects (fixed or filed).
  - Changed executable Rust lines meet the coverage gate (on `merge_group`, `server-rust-lane` enforces 90% standard / 95% critical changed-line coverage via `scripts/ci/report-rust-changed-coverage.py`; `pr-precheck` runs without coverage instrumentation or enforcement).
- **Review protocol:**
  - For an authorized external review, [prepare and inspect a scoped brief](../guides/TASK_EXECUTION_AND_CLEANUP.md#prepare-a-review-brief) before dispatch. Keep the private checkout and raw evidence local.
  - Run a fresh read-only review per PR (never the authoring session) with explicit diff range, files/callers, and pre-run greps. Small PRs queuing together may share one call (one verdict per PR).
  - Skip LLM review for pure docs-only changes, deleting unreferenced files (after grepping callers), and Dependabot version bumps (CI is gate); keep review for CI, guards, `deny.toml`, and code.
  - Verify findings in code and label each `INTRODUCED` or `PRE-EXISTING`, plus `IN-SCOPE` or `OUT-OF-SCOPE`. Only `INTRODUCED` or `IN-SCOPE` defects block; file follow-ups for non-blocking findings.
  - Bundle all open blocking findings into one fix round; fix rounds get a delta review of fix commits only. Max 3 rounds normal (4th triggers re-plan); 1 full + 1 delta for risk areas (escalate unresolved disputes to owner).
  - Apply [AI_ASSISTED_TESTING.md](../standards/AI_ASSISTED_TESTING.md) to test diffs; gate the integration tip after several merges.

## Merge queue & GitHub API

- Merge `origin/main` (merge commit, never force-push) into each ticket branch before queuing; resolve conflicts and rerun CI if needed. Queue green PRs as a group. Use the GraphQL `enqueuePullRequest`/`dequeuePullRequest` mutations in [TASK_EXECUTION_AND_CLEANUP.md](../guides/TASK_EXECUTION_AND_CLEANUP.md#windows--wsl2-hosts) (`gh pr merge --auto` is disabled).
- Respect the shared 5,000 REST/hr account limit: never run `gh run watch` or polling loops; use `If-None-Match` ETags (304 is free), batch/GraphQL reads, filtered failure logs only, and `gh api rate_limit` (free) before bursts. Back off at `<1,000` (5 min), `<200` (15 min), and wait for reset on 403/429; an API error is never a test/gate failure.
- Edit running scripts atomically (write temp file, then `mv`); stop only owned processes by recorded PID and start time.

## Skill & DOX maintenance

- **Local skills:** skills live per developer machine in each harness's plugin/skill directory; this repo ships no agent skills, hooks, or harness config. Keep skill entrypoints short and conditional—do not preload full planning workflows for routine edits or doc moves.
- **Project design authority:** pick the smallest suitable design workflow with no overlapping audits. Project authority overrides skill defaults: keep Svelte 5, existing components, semantic design tokens, approved fonts/icons, localization, accessibility, and CSP—never add React/Next.js, Tailwind, animation libraries, remote fonts, or placeholder assets because a skill suggests them. Dense dashboards, tables, multi-step workflows, native mobile, and real-time collaboration keep their existing UI owners and approved plans. `audit`/`critique` requests are read-only unless corrections are requested.
- **DOX & context-budget maintenance:** budgets are root ≤10,000 bytes, child ≤16,000, ancestor chain ≤32,000 (`bash scripts/guards/check-agent-context-budget.sh`; `bash scripts/guards/check-agent-docs.sh` adds mandatory hot-rail link/anchor checks plus baseline-compared active `DOX.md`/`*.DOX.md` and incoming link checks, failing explicitly if no comparison base resolves). When a hot rail grows, keep the invariant, owner, and link in the rail and move detail/history to the owning guide, plan, or archive—never delete a durable decision just to shorten a file. The dynamic guard covers new/untracked first-party rails, excludes generated/dependency dirs and directory symlinks, and requires instruction-file symlinks to resolve within the repo; never exploit exclusions to hide oversized rules. Preserve anchors with same-heading redirects, keep mechanical preservation separate from reviewed procedural corrections in receipts, and resolve historical domain contradictions via the current standard/ADR rather than invented policy.
- **Cold prompt-heuristic tracking:** unguarded workflow rules and graduated/retired guard history live forward-only in the cold [Harness ledger](harness-ledger.md) (excluded from hot `AGENTS.md` context budgets).
