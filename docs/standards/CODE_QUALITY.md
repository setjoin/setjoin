# Code quality and static-analysis standard

Status: mandatory for newly changed code. The fixed machine-readable catalog is
`config/quality-tools.json`; the evidence and license review is
`retired-docs:superpowers/research/2026-08-25-repository-static-analysis-toolchain.md`.

## Objectives

Setjoin separates three concerns instead of treating every tool as a generic
"linter":

1. code conventions and deterministic formatting;
2. compiler/type/static correctness and project-specific invariants; and
3. source, dependency, container and deployment security.

A blocking gate must be pinned, reproducible without uploading source, and usable from a
checked-in front door. Scanners must not install themselves, fetch unpinned rule
packs, rewrite source, or contact production systems during a check.

## Front doors

```bash
bash scripts/ci/quality.sh list       # fixed language/tool inventory
bash scripts/ci/quality.sh doctor     # runner readiness, no scan
bash scripts/ci/quality.sh fast       # change-time blocking checks
bash scripts/ci/quality.sh full       # fast + Clippy/platform checks
bash scripts/ci/quality.sh security   # dependency, secret and workflow authorities
```

## Language ownership matrix

| Authored surface | Convention/correctness authority | Security authority | Runner |
| --- | --- | --- | --- |
| Rust (`server/`, `clients/`) | `rustfmt --check`, Clippy (`[workspace.lints.clippy]` denying `await_holding_lock`, `await_holding_refcell_ref`, `todo`, `unimplemented`, `dbg_macro`; `-D clippy::disallowed_methods` for `server/clippy.toml` `DateTimeParser::parse_pieces` and `std::thread::sleep`), `check-rust-unwrap-ratchet.sh`, `check-proptest-admission.sh` (`proptest`), family-isolation guard | `cargo deny --locked check` (RustSec advisories, licences, sources, bans) | macOS + Ubuntu |
| PL/pgSQL/SQL | schema load, PostgreSQL parser, project guards (`check-sql-fk-partition-hygiene.sh` unindexed-FK ratchet + zero `DEFAULT`-partition leakage), pgTAP | R1-R4/RLS/reducer guards | Ubuntu + disposable PostgreSQL |
| TypeScript/Svelte/CSS | strict TypeScript, `svelte-check`, ESLint (`route-raw-fetch` with zero remaining baseline routes after retiring all 15 in `#709`, `no-aria-label-dom-query`, `setjoin-ratchet/require-each-key`, `setjoin-ratchet/prefer-svelte-reactivity`, & `setjoin-ratchet/no-raw-title-attr` in `webmail/eslint-ratchets.mjs`, `svelte/no-unused-svelte-ignore`, `@typescript-eslint/no-unused-vars`, `@typescript-eslint/no-floating-promises` & `@typescript-eslint/no-misused-promises` via `projectService` across `webmail/src/**/*.ts`, `webmail/e2e/**/*.ts`, `webmail/rehearsal/**/*.ts`, `eslint-plugin-playwright` on `webmail/e2e/**/*.ts`), Stylelint, Vitest token/spacing ratchets (`spacing-lint.test.ts` zero-baseline UI primitives + full-SPA ratchet, `token-usage.test.ts`) | npm audit and project CSP/XSS tests | macOS + Ubuntu |
| Electron TypeScript | TypeScript and Biome | npm audit and Electron security tests | macOS + Ubuntu/Windows packaging |
| ArkTS | pinned Hvigor/DevEco compile and Setjoin bridge guards | platform build/security checks | DevEco-capable macOS runner |
| Shell | declared-shell syntax, ShellCheck, and shfmt debt ratchet | ShellCheck plus project destructive-action guards | macOS + Ubuntu |
| Python | parser gate plus pinned Ruff check/format | choose one measured AST rule owner before promotion | Ubuntu |
| PowerShell | parser gate; PSScriptAnalyzer | signed collector and Exchange evidence guards | Windows |
| Docker/YAML/JSON/TOML | owning schema/build checks | Actionlint for workflows | Ubuntu |

There is no tracked authored Go (all server-side Go code, `golangci-lint`, `govulncheck`, and `config/errcheck-mailserver.baseline` were deleted in `#142`, [ARCH-031](../adr/ARCH-031-go-is-deleted.md)), Swift, Kotlin or Java. Tauri/UniFFI-generated
products are checked by their platform compiler/build lane; generated or
vendored reference code must not become a second lint authority.

## Rust authoring conventions

Beyond the toolchain gate above, Rust server (`server/`) and client (`clients/`) code follows these house rules:

- `cargo fmt --check` clean; `server/Cargo.toml` `[workspace.lints.clippy]` denies `await_holding_lock`, `await_holding_refcell_ref`, `todo`, `unimplemented`, and `dbg_macro`, and `scripts/ci/quick-check.sh` runs `cargo clippy --locked --all-targets -- -D clippy::disallowed_methods` (enforcing `server/clippy.toml` bans on `jiff::fmt::temporal::DateTimeParser::parse_pieces` and `std::thread::sleep`; newly authored code must introduce zero Clippy warnings while pre-existing workspace warnings are cleaned incrementally).
- Non-test `.unwrap()`, `.expect()`, and `panic!()` occurrences across `server/{bins,crates}/**/*.rs` are governed by the exact-occurrence multiset ratchet `scripts/guards/check-rust-unwrap-ratchet.sh` and `config/rust-unwrap-ratchet-baseline.json` (new additions fail; reductions must ratchet the baseline down).
- Untrusted-input parser boundaries maintain deterministic `proptest` suites (`src/proptest_test.rs`, fixed seed, `failure_persistence: None`) verified by `scripts/guards/check-proptest-admission.sh`; any surfaced property or `cargo-fuzz` crash reproducer is promoted into a permanent `#[test]` under `mod fuzz_regressions` in the owning crate's `src/proptest_test.rs` (see `server/fuzz/README.md`).
- Commit `Cargo.lock` and keep `--locked` reproducible builds. Note that `server/fuzz/` is an intentionally standalone `[workspace]` package excluded from `server/Cargo.toml` and `server/deny.toml` so `libfuzzer-sys` never enters the production server dependency graph.
- Enforce domain-family isolation (`scripts/guards/check-rust-family-isolation.py`) and licence/advisory policy (`cargo deny --locked check`, `server/license-exception-reasons.toml`).
- Multi-statement business logic belongs in PL/pgSQL reducers (`sql/reducers/`) per [ARCH-028](../adr/ARCH-028-rust-replaces-go-reducers-stay.md) and [ARCH-031](../adr/ARCH-031-go-is-deleted.md).
- Register every new crate or binary in `server/AGENTS.md` or `clients/AGENTS.md`.

## SQL boundary

Generic SQL formatters cannot prove mailbox ownership, RLS, reducer state bumps,
transactional notifications or audit effects. PostgreSQL schema load, pgTAP,
`scripts/guards/check-sql-fk-partition-hygiene.sh` (unindexed foreign-key baseline
ratchet in `config/sql-unindexed-fk-baseline.json` plus zero unintended rows in
`DEFAULT` partitions), and Setjoin's database-security guards remain authoritative
for merge gates; synthetic-volume `EXPLAIN` plan checks run non-blocking in the
weekly assurance workflow (`.github/workflows/weekly-assurance.yml` via
`scripts/ci/explain-audit.py`).

## Suppressions and generated code

- Fix a real defect before suppressing it.
- A suppression names the exact rule, has the smallest practical scope, and
  explains why the operation is safe or intentionally ignored.
- Do not disable an analyzer by matching its entire diagnostic class unless a
  stricter checked-in exact-occurrence ratchet owns that same class and the
  exception names the replacement gate.
- Do not weaken tests, warnings-as-errors, type checking or security rules to
  make a lane green.
- Exclude generated builds, dependency trees, offline references and retained
  evidence at the inventory boundary, not through scattered wildcard ignores.
- Auto-fix commands are developer conveniences only; blocking lanes are
  check-only and the resulting diff must be reviewed.

## Admission of another tool

A new tool enters the catalog only after all of the following are recorded:

1. exact version and license obligations;
2. checked-in configuration and deterministic exit-code contract;
3. an offline installation or mirror procedure for the owning runner;
4. a self-test proving malformed input or a planted finding fails;
5. measured noise/duplication against existing authorities; and
6. a clean repository run, or a checked-in exact-occurrence debt ledger that
   rejects additions and is described honestly as a ratchet rather than clean.

Ruff is blocking. shfmt is addition-blocking with 147 registered legacy files.
PSScriptAnalyzer 1.25.0 is clean locally and remains Windows-only for its platform
gate. Gitleaks scans staged changes (`--pre-commit`); the stale full-history
baseline was retired for the public release (#555). Actionlint is clean. Semgrep, OSV Scanner, Trivy, Zizmor, `plpgsql_check`,
Hadolint, yamllint and the unverified ArkTS Code Linter were removed
from the active catalog on 2026-08-25: they did not have a deterministic,
offline, clean and non-duplicative runner contract. Reconsidering one requires a
new evidence-backed admission rather than carrying a non-running queue.
`cargo-deny` (0.19.0) was subsequently admitted for `server/` with pinned offline/CI enforcement (`scripts/guards/check-server-rust.sh`, `scripts/ci/pre-ci.sh`).
`eslint-plugin-playwright` (`2.12.2`, MIT license) was subsequently admitted for `webmail/e2e/**/*.ts` under the 6-point admission contract: (1) pinned exact version `2.12.2` (`MIT`) in `webmail/package.json` and `webmail/package-lock.json`; (2) checked-in flat ESLint configuration in `webmail/eslint.config.mjs` enforcing `playwright/no-wait-for-timeout`, `playwright/no-force-option`, `playwright/no-networkidle`, `playwright/missing-playwright-await`, `playwright/no-element-handle`, and `playwright/no-skipped-test` (`allowConditional: true`) with deterministic `eslint . --max-warnings 0` exit contract; (3) offline installation via `npm-lock` (`webmail/package-lock.json`); (4) planted-violation self-test in `webmail/src/lib/eslint-playwright.rule.test.ts` proving each rule rejects planted violations while conditional `test.skip(!LIVE, ...)` gates and compliant assertions pass; (5) zero duplication against existing authorities (existing custom rules cover `src/routes/` raw `fetch()` and `src/` `[aria-label=...]` DOM queries, whereas `eslint-plugin-playwright` owns Playwright spec anti-patterns under `webmail/e2e/**/*.ts`); and (6) clean repository run across `webmail` (`0` errors, `0` warnings).
`proptest` (`1.12.0`, `MIT OR Apache-2.0` license) was subsequently admitted for Rust untrusted-input parser property testing under the 6-point admission contract: (1) pinned exact version `1.12.0` (`MIT OR Apache-2.0`) in `server/Cargo.toml` (`[workspace.dependencies]`) and `server/Cargo.lock`, verified clean by `cargo deny --locked check`; (2) checked-in deterministic `ProptestConfig` in every suite (`cases: 256`, `max_shrink_iters: 1024`, `failure_persistence: None` so runs never emit untracked `proptest-regressions/` files, and fixed `RngSeed::Fixed(...)`) with deterministic `cargo test --locked` / `cargo nextest run --locked` exit contract and a mandatory regression-promotion convention (every surfaced defect is fixed with a permanent deterministic `#[test]` carrying the minimal shrunk counterexample alongside the property suite); (3) offline installation via `server/Cargo.lock` (`cargo test --locked --offline` after fetch); (4) planted-violation self-test in `scripts/guards/check-proptest-admission.sh --self-test` proving in a throwaway temporary package (without mutating committed files) that a planted parser defect fails non-zero and shrinks to a `minimal failing input:` counterexample while the fixed parser passes; (5) zero duplication against existing authorities (`clippy` owns static lints and banned APIs, `cargo-deny` owns advisories/licences/bans, and `proptest` owns randomized parser invariants under `#[cfg(test)]`); and (6) clean repository run across 14 required parser boundaries (`server/crates/mime`, `server/crates/certificates`, `server/crates/calendar-format`, `server/crates/presentation-format`, `server/crates/contracts`, `server/crates/protocols/smtp`, `server/crates/protocols/imap`, `server/crates/domains/identity`, `server/crates/spreadsheet`, `server/crates/backup`, `server/bins/auth`, `server/bins/mailctl`, `server/crates/office-docx`, and `server/crates/domains/notes`).

Non-blocking weekly assurance tools (`cargo-fuzz` over standalone `server/fuzz/`, `cargo-mutants` over `setjoin-authz`/`setjoin-contracts`/`setjoin-db`, `schemathesis` against `contracts/edge/openapi/edge.v1.yaml`, and synthetic-volume `scripts/ci/explain-audit.py`) run strictly on `schedule` and `workflow_dispatch` in `.github/workflows/weekly-assurance.yml` and are intentionally excluded from `config/quality-tools.json` merge-blocking gates.
