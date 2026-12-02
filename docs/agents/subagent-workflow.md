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

## Risk areas & stop rule

- **Risk-area plan review:** changes touching **auth/tokens, tenant isolation/ACL, crypto/keys/signing, user-data delete/move, migrations, data egress, production**, or concurrency/protocol design must write a short `PLAN.md` (threats, invariant, failure cases—full quota, old/large data, mid-run restart, concurrency—abusable inputs, upgrade path, and required tests; keep `PLAN.md` out of commits) and pass a **fresh read-only plan review** before coding. Reviewer cases become required tests.
- **Record & `HOLD` rule:** repo files are the system of record for durable decisions and evidence, not chat transcripts. Missing, malformed, or truncated required checks or reviews remain `HOLD` and are never converted into a pass.
- **Stop rule:** after at most **two correction cycles per stage**, reassess remaining findings: continue safe authorized corrections or isolate the next bounded unit; escalate material user decisions or unavailable irreplaceable evidence as a named `HOLD`. Never repeat an unchanged review to seek a better score.
- **Investigation & stalls:** investigate unknown causes read-only first. Cap stalled runs (~30 min) by writing `PROGRESS.md` and escalating.

## Pre-report checklist

- Treat "bounded" or "unlikely" caveats as findings: fix them or file a follow-up.
- Check callers before any "delete X" ticket; verify export/copy/squash file lists match `git ls-tree -r` of the source commit.
- Check diffs for: cleanup leaks, stale docs, pinned counts, weakened assertions, Go-only checks skipped by native routes, transaction error paths, wrong-scope code, and merge-resolution loss.

## Builds, guards & tests

- **CI-first:** run builds and tests on GitHub-hosted runners (`pr-precheck.yml` `aggregate` on PRs; `server-rust lane` on merge queue; manual `gh workflow run quick-check.yml -R setjoin/setjoin --ref <branch>` without a PR).
- **Local Rust:** compile and run targeted tests locally when a Linux/WSL2 toolchain + PG17 is provisioned (prefer `-p <crate>` / `--lib` with `CARGO_BUILD_JOBS=2`, see [TASK_EXECUTION_AND_CLEANUP.md](../guides/TASK_EXECUTION_AND_CLEANUP.md#windows--wsl2-hosts)); otherwise fall back to `rustfmt` + CI precheck. Format only added/touched files (`bash scripts/ci/fmt-added.sh`); never run workspace-wide `cargo fmt`.
- **Standalone guards:** PR pre-check omits merge-queue `guards`, so run relevant no-cargo/no-DB guards before opening a PR:
  - Reducers/callers: `bash scripts/guards/check-audit-coverage.sh`, `bash scripts/guards/check-app-notify.sh`
  - Route flips: `python3 scripts/test-check-gofree-rehearsal.py`
  - New SQL functions: `bash scripts/guards/check-xinchuang-matrix.sh`
  - Conformance READMEs: `bash scripts/check-recorder-docs.sh`
  - Oracle/catalog changes: `python3 scripts/guards/check-gofree-oracle-adequacy.py --preflight-only`
  - AGENTS/DOX edits: `bash scripts/guards/check-agent-context-budget.sh`, `bash scripts/guards/check-agent-docs.sh`
- Search open issues and branches before fixing a failing test.
- **Flake rule:** rerun a failing test alone (passes = flake, file + re-gate once; fails twice = real failure).

## Review gate

- Run a fresh read-only review per PR (never the authoring session) with explicit diff range, files/callers, and pre-run greps. Small PRs queuing together may share one call (one verdict per PR).
- Skip LLM review for pure docs-only changes, deleting unreferenced files (after grepping callers), and Dependabot version bumps (CI is gate); keep review for CI, guards, `deny.toml`, and code.
- Verify findings in code and label each `INTRODUCED` or `PRE-EXISTING`, plus `IN-SCOPE` or `OUT-OF-SCOPE`. Only `INTRODUCED` or `IN-SCOPE` defects block; file follow-ups for non-blocking findings.
- Bundle all open blocking findings into one fix round; fix rounds get a delta review of fix commits only. Max 3 rounds normal (4th triggers re-plan); 1 full + 1 delta for risk areas (escalate unresolved disputes to owner).
- Apply `docs/standards/AI_ASSISTED_TESTING.md` to test diffs; gate the integration tip after several merges.

## Merge queue & GitHub API

- Merge `origin/main` (merge commit, never force-push) into each ticket branch before queuing; resolve conflicts and rerun CI if needed. Queue green PRs as a group.
- Respect the shared 5,000 REST/hr account limit: never run `gh run watch` or polling loops; use `If-None-Match` ETags (304 is free), batch/GraphQL reads, filtered failure logs only, and `gh api rate_limit` (free) before bursts. Back off at `<1,000` (5 min), `<200` (15 min), and wait for reset on 403/429; an API error is never a test/gate failure.
- Edit running scripts atomically (write temp file, then `mv`); stop only owned processes by recorded PID and start time.

## Skill & DOX maintenance

- **Local skills:** skills live per developer machine in each harness's plugin/skill directory; this repo ships no agent skills, hooks, or harness config. Keep skill entrypoints short and conditional—do not preload full planning workflows for routine edits or doc moves.
- **Project design authority:** pick the smallest suitable design workflow with no overlapping audits. Project authority overrides skill defaults: keep Svelte 5, existing components, semantic design tokens, approved fonts/icons, localization, accessibility, and CSP—never add React/Next.js, Tailwind, animation libraries, remote fonts, or placeholder assets because a skill suggests them. Dense dashboards, tables, multi-step workflows, native mobile, and real-time collaboration keep their existing UI owners and approved plans. `audit`/`critique` requests are read-only unless corrections are requested.
- **DOX & context-budget maintenance:** budgets are root ≤10,000 bytes, child ≤16,000, ancestor chain ≤32,000 (`bash scripts/guards/check-agent-context-budget.sh`; `bash scripts/guards/check-agent-docs.sh` adds link/anchor checks). When a hot rail grows, keep the invariant, owner, and link in the rail and move detail/history to the owning guide, plan, or archive—never delete a durable decision just to shorten a file. The dynamic guard covers new/untracked first-party rails, excludes generated/dependency dirs and directory symlinks, and requires instruction-file symlinks to resolve within the repo; never exploit exclusions to hide oversized rules. Preserve anchors with same-heading redirects, keep mechanical preservation separate from reviewed procedural corrections in receipts, and resolve historical domain contradictions via the current standard/ADR rather than invented policy.
