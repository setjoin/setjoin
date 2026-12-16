# docs/ — AGENTS.md (hot documentation rail)

## Purpose

`docs/` is Setjoin’s authoritative knowledge base for standards, ADRs, specs, plans,
protocols, guides, compliance, audits and archives. It owns docs, not code.

Use targeted search for old material rather than keeping a catalog of every historical document in hot context.

## Local contracts

- Specs define what/why; plans define executable engineering steps.
- Specs and plans are not kept in this repository. `retired-docs:<path>` citations name
  removed internal documents and do not resolve.
- Durable architecture decisions live in `adr/` as `ARCH-NNN-*` or `DES-NNN-*`.
- Enforced rules live in `standards/` and are mandatory.
- Raw RFC text under `ref/rfcs/` or `ref/rfc/` is normative when protocol behavior is disputed.
- Operator procedures live in `guides/`; compliance claims live in `compliance/`; audit history lives in `audit/`.

## Find the right document

Follow the known source path and relevant owner sections; search for unknown entry points. These are stable entry points, not a reading list:

- System architecture: `architecture.md`
- Post-Go canonical architecture ADR: [ARCH-031](adr/ARCH-031-go-is-deleted.md) (closes [ARCH-028](adr/ARCH-028-rust-replaces-go-reducers-stay.md) migration phase; Go deleted in `#142`)
- Work-order/phases: `phases.md`
- Feature matrix: `features.md`
- Product positioning and claim gates: `product-positioning.md`
- [Package operations](DOX.md#package-operations) and [upgrade procedures](guides/UPGRADE.md)
- [Application recovery and approval retention](guides/UPGRADE_RECOVERY.md) and [restore proof](guides/RESTORE_REHEARSAL.md). Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Use `mailctl backup`, verified restore and coordinated PostgreSQL WAL/PITR.
- [Mail rules and preview limits](ref/RULES.md#preview-a-personal-rule)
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
- Program status directory: `agents/PROGRAM_STATUS.md`
- Verification command catalog: `guides/VERIFICATION_COMMANDS.md`
- Execution/cleanup: `guides/TASK_EXECUTION_AND_CLEANUP.md`

Protocol work must read the matching `ref/protocols/*.md` and raw RFC before code changes. Do not rely on model memory for normative protocol behavior.

## Naming and lifecycle

- Specs/plans: `YYYY-MM-DD-topic[-design].md`.
- Standards: `SCREAMING_SNAKE.md`.
- ADRs: `ARCH-NNN-topic.md` or `DES-NNN-topic.md`.
- Do not leave a completed plan marked active.
- Delete stale hot-context prose; preserve useful history in an archive with a pointer from the current authority.
- Never copy large completed-program narratives back into root `AGENTS.md` or the issue queue.

## Programs and history

Status: `agents/PROGRAM_STATUS.md`; queue: GitHub issues. `verification/` keeps only the
machine-read inputs that guards and tests consume.
Implementation completion does not enable production: each feature keeps its default-OFF
flags until a separate rollout decision.

## Verification

- Confirm every newly referenced path exists.
- Run `git diff --check`.
- Run `bash scripts/guards/check-agent-docs.sh` when changing hot agent/DOX context or moving/renaming docs (see [Agent and DOX link verification](guides/VERIFICATION_COMMANDS.md#agent-and-dox-link-verification)).
- When changing reducer-error documentation, cross-check codes against `sql/` and the Rust reducer-error mapper (`server/crates/domains/jmap/src/http/family/reducer_error.rs`).

## Child DOX Index

None. `docs/` is documentation-only.
