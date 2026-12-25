# Harness Ledger (Cold, Forward-Only)

Cold ledger for agent prompt heuristics, graduated CI guards, and retired workflow rules. This file is excluded from hot `AGENTS.md` context-budget ceilings (`scripts/guards/check-agent-context-budget.py`) while its relative links are verified fail-closed by `scripts/guards/check-agent-docs.sh`.

## Maintenance & 1–2 Retro-Cycle Rule

- **Forward-only seed:** append new unguarded heuristics or status transitions here rather than bloating hot `AGENTS.md` rails.
- **1–2 retro-cycle deletion/graduation rule:** review every `Live` row within **1–2 retro cycles** and take one of three actions:
  1. **Graduated** — encode the invariant as a deterministic CI guard/lint and link the enforcing guard script.
  2. **Retired** — mark superseded rules with the ticket/ADR that removed the underlying mechanism, then prune in the following cycle.
  3. **Deleted** — delete non-actionable or obsolete prompt heuristics after 1–2 retro cycles so the ledger never becomes stale lore.

## Ledger Entries

| ID | Rule / Heuristic | Status | Enforcing Guard / Authority | Cycle / Ticket |
|---|---|---|---|---|
| HL-01 | Run affected no-DB guards locally before opening a PR because `pr-precheck.yml` omits merge-queue `guards` | Live | [subagent-workflow.md](subagent-workflow.md#builds-guards--tests) | `#757` |
| HL-02 | Format only added/touched Rust files via `fmt-added.sh`; never run workspace-wide `cargo fmt` | Live | [fmt-added.sh](../../scripts/ci/fmt-added.sh) | `#757` |
| HL-03 | Never repeat an unchanged review to seek a better score; stop after at most 2 correction cycles per stage (`HOLD`) | Live | [subagent-workflow.md](subagent-workflow.md#risk-areas--stop-rule) | `#757` |
| HL-04 | Search open issues and branches before fixing a failing test; never push `main` or force-push | Live | [AGENTS.md](../../AGENTS.md#conventions-and-verification) | `#757` |
| HL-05 | Audit all callers (`git grep` / `git ls-tree -r`) before any delete ticket and treat `"bounded"` / `"unlikely"` caveats as defects | Live | [subagent-workflow.md](subagent-workflow.md#pre-report-checklist--review-gate) | `#757` |
| HL-06 | Deleted crate/path references in `server/**/*.md` must be removed or marked retired | Graduated | [check-dox-deleted-crates.sh](../../scripts/guards/check-dox-deleted-crates.sh) | `#757` |
| HL-07 | DOX hot-rail byte ceilings and markdown link/anchor integrity | Graduated | [check-agent-context-budget.sh](../../scripts/guards/check-agent-context-budget.sh), [check-agent-docs.sh](../../scripts/guards/check-agent-docs.sh) | `#757` |
| HL-08 | Ban OpenAPI proc-macros in server crates and ratchet non-test `.unwrap()` / `.expect()` / `panic!()` | Graduated | [check-openapi-proc-macro-ban.sh](../../scripts/guards/check-openapi-proc-macro-ban.sh), [check-rust-unwrap-ratchet.sh](../../scripts/guards/check-rust-unwrap-ratchet.sh) | `#561` / `#757` |
| HL-10 | Deliver upgraded reducer functions through changed `sql/dbschema/V*.sql` migrations | Graduated | [check-reducer-upgrade-delivery.sh](../../scripts/guards/check-reducer-upgrade-delivery.sh) | Retro harness |
| HL-11 | Validate FK baseline JSON sorting, uniqueness, and count offline | Graduated | [check-sql-fk-baseline-json.sh](../../scripts/guards/check-sql-fk-baseline-json.sh) | Retro harness |
| HL-12 | Keep side effects and upgrade checks out of assertions stripped by `python -O` | Graduated | [check-python-test-asserts.sh](../../scripts/guards/check-python-test-asserts.sh) | Retro harness |
| HL-13 | Verify PG15+ worker ownership transfers and the PG17 FORCE RLS check for FK DDL under `setjoin_owner` | Graduated | [check-identity-owner-migrations.sh](../../scripts/guards/check-identity-owner-migrations.sh) | Retro harness |
| HL-14 | Use `fmt-added.sh --touched --check` on branches modifying existing Rust files alongside `quick-check.sh`'s added-only fmt step | Graduated | [fmt-added.sh](../../scripts/ci/fmt-added.sh) | `#801` / `#802` retro |
| HL-15 | Verify `BACKUP_*` runtime backup credentials stay exclusively in `setjoind-auth.env` and never project into `setjoind.env` | Graduated | [test-install-front-door.sh](../../deploy/scripts/test-install-front-door.sh) | `#801` / `#802` retro |
| HL-16 | Check nested guides, deployment scripts and the OCI README. Include contributor and standards documentation when removing Rust dependencies. | Graduated | [Operator references](../../scripts/guards/check-deploy-doc-currency.sh) and [removed crates](../../scripts/guards/check-dox-deleted-crates.py) | `#801` / `#802` retro, `#756` |
| HL-17 | Keep the Meet origin regression and summary tests in the Webmail self-test, and fail on interrupted cleanup or a stale listener | Graduated | [Wiring and negative controls](../../scripts/guards/check-test-gate-wiring.sh) and [lifecycle tests](../../webmail/e2e/scripts/test-stack-lifecycle.py) | W0 local CI retro |
| HL-18 | Preserve WSL exit codes and bind private review briefs to the tested commits | Graduated | [WSL controls](../../scripts/dev/run-wsl-check.test.ps1) and [review preflight tests](../../scripts/dev/test-prepare-review-brief.py) | W0 local CI retro |
| HL-19 | Schema fixture registry sync, V003 pinned entitlement routine digests, V012+ $preflight$ vs reload-reducers collision, and single root CONTEXT.md glossary | Graduated | [check-schema-fixture-sync.sh](../../scripts/guards/check-schema-fixture-sync.sh) | `#948` / retro |
