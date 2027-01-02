# docs/ — AGENTS.md (hot documentation rail)

## Purpose

`docs/` owns Setjoin’s standards, ADRs, protocol references, guides, compliance
records, audits and archives.

Use targeted search for old material rather than keeping a catalog of every historical document in hot context.

## Local contracts

- GitHub issues hold current specs and acceptance criteria. Plans describe engineering steps.
- `retired-docs:<path>` citations name removed internal records and do not resolve.
- Durable architecture decisions live in `adr/` as `ARCH-NNN-*` or `DES-NNN-*`.
- Enforced rules live in `standards/` and are mandatory.
- Raw RFC text under `ref/rfcs/` or `ref/rfc/` is normative when protocol behavior is disputed.
- Operator procedures live in `guides/`; compliance claims live in `compliance/`; audit history lives in `audit/`.
- Root domain glossary is [CONTEXT.md](../CONTEXT.md); do not create a duplicate GLOSSARY.md.

## Find the right document

Follow the known source path and relevant owner sections; search for unknown entry points. These are stable entry points, not a reading list:

- System architecture: `architecture.md`
- Post-Go canonical architecture ADR: [ARCH-031](adr/ARCH-031-go-is-deleted.md) (closes [ARCH-028](adr/ARCH-028-rust-replaces-go-reducers-stay.md) migration phase; Go deleted in `#142`)
- The [Mailserver phase checklist](phases.md) records earlier work from May 2026 onward.
- Feature matrix: `features.md`
- Product positioning and claim gates: `product-positioning.md`
- [Schema lineage](guides/SCHEMA_BASELINE.md), [package operations](DOX.md#package-operations) and [upgrade procedures](guides/UPGRADE.md), including [IMAP V037](guides/UPGRADE.md#imap-dates-in-v037)
- [Package recovery, shutdown evidence and approval retention](guides/UPGRADE_RECOVERY.md) and [restore proof](guides/RESTORE_REHEARSAL.md), including [bootstrap role matching](guides/RESTORE_REHEARSAL.md#match-the-bootstrap-role). Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Use `mailctl backup`, verified restore and coordinated PostgreSQL WAL/PITR.
- [Mail rules and preview limits](ref/RULES.md#preview-a-personal-rule)
- [Deleted-items recovery and session interval](ref/JMAP.md#deleted-items-recovery)
- Reducer errors: `reducer-error-codes.md`
- Database security: `standards/DATABASE_SECURITY.md`
- Input validation: `standards/INPUT_VALIDATION.md`
- AI-assisted testing and evidence: `standards/AI_ASSISTED_TESTING.md`
- Identity account classes and protected-account boundary: `standards/IDENTITY_ACCOUNT_CLASSES.md`
- Dependencies/toolchain: `standards/DEPENDENCIES.md`
- Code quality and static analysis: `standards/CODE_QUALITY.md`
- API error shape: `standards/API_ERROR_SHAPE.md`
- Conditional-access break glass: `standards/CONDITIONAL_ACCESS_BREAK_GLASS.md`
- Push ECIES wire contract: `standards/PUSH_ECIES_CONTRACT.md`
- Agent skills (GitHub issue tracker, triage labels, domain docs): `agents/skills.md`
- Agent governance, harness context/feedback, planning pipeline, skill maintenance, and subagent workflow: `agents/subagent-workflow.md` (cold prompt-heuristic ledger: `agents/harness-ledger.md`)
- [First Core GA wave owners](agents/PROGRAM_STATUS.md#first-core-ga), [W6 evidence](verification/2026-12-20-first-core-ga-w6.md) and [decisions](README.md#decisions), including both ARCH-012 records and migrated issue numbers
- [Server build profiles](../.github/CI-RUNNERS.md#first-core-ga-server-builds) and [cross-architecture evidence](compliance/XINCHUANG.md#6-ci-pipeline)
- [Verification commands](guides/VERIFICATION_COMMANDS.md) and [nightly and candidate browser evidence](DOX.md#nightly-browser-evidence)
- [Execution and cleanup](guides/TASK_EXECUTION_AND_CLEANUP.md), [WSL checks](guides/TASK_EXECUTION_AND_CLEANUP.md#local-wsl-checks) and [local review preflight](guides/TASK_EXECUTION_AND_CLEANUP.md#prepare-a-review-brief)

Protocol work must read the matching `ref/protocols/*.md` and raw RFC before code changes. Do not rely on model memory for normative protocol behavior.

## Naming and lifecycle

- Specs/plans: `YYYY-MM-DD-topic[-design].md`.
- Standards: `SCREAMING_SNAKE.md`.
- ADRs: `ARCH-NNN-topic.md` or `DES-NNN-topic.md`.
- Do not leave a completed plan marked active.
- Delete stale hot-context prose; preserve useful history in an archive with a pointer from the current authority.
- Never copy large completed-program narratives back into root `AGENTS.md` or the issue queue.

## Programs and history

Use the [program directory](agents/PROGRAM_STATUS.md) to find owners and
[GitHub issues](https://github.com/setjoin/setjoin/issues) for acceptance and blockers. `verification/` retains
inputs for guards and tests alongside dated qualification records.
Keep rollout-gated features off until a separate rollout decision. For admin switch
defaults, follow [ARCH-041](adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md)
and the registry on the selected revision.

## Verification

- [Documentation checks](DOX.md#documentation-checks) cover operator guidance and stale dependency references.

- Confirm every newly referenced path exists.
- Run `git diff --check`.
- Run `bash scripts/guards/check-agent-docs.sh` when changing hot agent/DOX context or moving/renaming docs (see [Agent and DOX link verification](guides/VERIFICATION_COMMANDS.md#agent-and-dox-link-verification)).
- When changing reducer-error documentation, cross-check codes against `sql/` and the Rust reducer-error mapper (`server/crates/domains/jmap/src/http/family/reducer_error.rs`).

## Child DOX Index

None. `docs/` is documentation-only.
