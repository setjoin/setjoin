# Setjoin

Self-hosted productivity suite: Rust server (`setjoind`, `mailctl`, `asrbotd`), PL/pgSQL reducers, SvelteKit UI, native clients, and collaboration sidecars (Go deleted in `#142`, [ARCH-031](docs/adr/ARCH-031-go-is-deleted.md)). `AGENTS.md` is canonical; `CLAUDE.md` is its symlink.

## DOX contract

`AGENTS.md` files bind their subtrees ([DOX](https://github.com/agent0ai/dox)).

1. **Before editing:** read `AGENTS.md` from root → target, then task-relevant DOX sections and standards. Nearest doc controls local detail; no child weakens root.
2. **After editing:** update the owning `AGENTS.md`/DOX and parent Child DOX Index when purpose, contracts, workflows, permissions, side effects, or structure change.
3. **Closeout:** remove stale/contradictory text, run affected verification, and report any doc intentionally left unchanged.

Budgets: root ≤10,000 bytes, child ≤16,000, chain ≤32,000 (`scripts/guards/check-agent-context-budget.sh`). Move detail behind pointers; mechanical moves preserve text verbatim.

## Architecture invariants

- **Logic where data lives:** PL/pgSQL reducers in `sql/reducers/` own business logic. Rust (`server/`, primary server binary `setjoind`) is the canonical protocol and orchestration layer after Go deletion (Go-free spec #25, [ARCH-028](docs/adr/ARCH-028-rust-replaces-go-reducers-stay.md), [ARCH-031](docs/adr/ARCH-031-go-is-deleted.md)). Rust calls reducers instead of reimplementing multi-statement logic; mutators commit data, state bumps, audit, and `pg_notify` in one transaction.
- **Connections:** `DB_DSN` is the PgBouncer request pool (`setjoin_app`, `NOSUPERUSER NOBYPASSRLS`, owns nothing — enforced fail-closed at startup in Release N+1 `#547`); `DB_DIRECT_DSN` is `LISTEN/NOTIFY` only; `DB_WORKER_DSN` (`setjoin_worker`, `BYPASSRLS`, distinct from `DB_DSN`) serves explicit cross-tenant workers; `DB_OWNER_DSN` owns partitions/DDL (never loaded by production runtime units per DEPLOY-004). Split privileges by credential; keep `SET ROLE` off shared pools. Startup/drain: `server/AGENTS.md` and `deploy/AGENTS.md`.
- **Storage:** attachments are SHA-256 content-addressed in SeaweedFS/S3; blob lifecycle is owned by Mark-and-Sweep GC (`V292`/`V293`, `config/blob-reference-manifest.json`, `blobs.ref_count` retired).
- **Tags:** Gmail-style multi-label tags; `location` and `snooze` are exclusive groups; Archive removes `location`.
- **Sidecars:** LiveKit, Egress, Valkey, FunASR, and native preview helpers are peripherals, never authority stores. Revocation evicts live media sessions.

## Database query security (enforced)

Read `docs/standards/DATABASE_SECURITY.md` before touching a user-data query.

- **R1:** `SELECT` filters by authenticated `user_id`/`mailbox_id`.
- **R2:** `INSERT` ownership comes from auth context, never request identity fields.
- **R3:** `UPDATE`/`DELETE` include ownership in the same `WHERE` (no check-then-mutate TOCTOU).
- **R4:** every user-data table has required isolation/RLS posture and tests.

## Conventions and verification

- Rust: `server/AGENTS.md`; PL/pgSQL: `sql/AGENTS.md`; Svelte: `webmail/AGENTS.md`; Deployment: `deploy/AGENTS.md`; static analysis and code quality: [CODE_QUALITY.md](docs/standards/CODE_QUALITY.md).
- Git: branch from `main`; commit/push only your branch when asked or per [subagent workflow](docs/agents/subagent-workflow.md); never push `main`; deploy only when asked; preserve unrelated dirty files.
- Verification: run affected lanes from [Verification commands](docs/guides/VERIFICATION_COMMANDS.md) or `bash scripts/verify-all.sh list`. Missing, skipped, or flaky-after-retry cases fail; keep tests strict and fix failures you caused.
- CI: GitHub-hosted runners only. Only merge-queue runs `scripts/run-guards.sh`, so run standalone guards for touched areas before opening a PR. A passing known-red guard blocks until removed from `scripts/guards-known-red.txt`.

## Execution environment and task cleanup

Read [execution and cleanup](docs/guides/TASK_EXECUTION_AND_CLEANUP.md) before builds, tests, services, or delegates. Use only Setjoin connection details; record temp resources before launch and clean only what you own.

## Programs and documentation

- Status: [program directory](docs/agents/PROGRAM_STATUS.md); queue: GitHub issues. Read only the owning plan; features stay OFF until a rollout decision admits them.
- Agent workflows: see [subagent workflow](docs/agents/subagent-workflow.md) for risk-area plan reviews, CI-first guards, merge-queue rules, and fresh read-only review gates.

## Agent skills

- **Issue tracker, triage labels & domain docs:** GitHub issues via `gh`, five canonical triage roles, and single-context `CONTEXT.md` + `docs/adr/` rules ([skills.md](docs/agents/skills.md)).

## Child DOX Index

- [x86_64 CI](.github/CI-RUNNERS.md#first-core-ga-server-builds), optional Beta builds, [weekly DB plans](.github/CI-RUNNERS.md#weekly-database-plans).
- [API reference menu](server/crates/domains/static/DOX.md#routes), [offline Exchange reports](server/bins/mailctl/DOX.md#offline-tools-355) and [print previews](webmail/DOX.md#calendar-srcroutescalendarpagesvelte).
- [Link notices](server/crates/domains/mail-security/DOX.md#link-notices), [sign-in documents](server/bins/auth/DOX.md#sign-in-documents) and [local browser completion](clients/DOX.md#setjoin-agent-clientsrustsetjoin-agent--agent-access-cli-mcp-stdio-bridge--skillmd).
- [Menus](webmail/DOX.md#app-shell-srcrouteslayoutsvelte), [local checks](webmail/e2e/DOX.md#local-stack-checks), [browser queue and W0 evidence](webmail/e2e/DOX.md#ci-posture--graduation-criteria).
- `server/AGENTS.md` — canonical Rust server workspace (`setjoind`, `mailctl`, `asrbotd`) covering shared boot configuration, [mail migration](server/crates/domains/mailboxes/RUNNER_EXCHANGE.md), [Edge routing](server/crates/edge-contract/DOX.md), [HTTP input, byte ranges and Problem Details](server/crates/http-wire/DOX.md), [transactional reads](server/crates/pg/DOX.md#complete-query-results-760), [CalDAV writes](server/crates/domains/calendar/DOX.md#caldav-http-slice-426), protocols, authz, [JMAP submission outcomes](server/crates/domains/jmap/DOX.md#identity-and-submission-317-328-356), [agent drafts](server/crates/domains/agent/DOX.md), [MAM writes](server/crates/domains/devices/DOX.md#slice-mam-311-default-on), domain HTTP handlers and adapters, [personal rule preview](server/crates/domains/rules/DOX.md#personal-rule-preview), [deferred blob promotion](server/crates/domains/blobs/DOX.md#deferred-promotion), supervised workers, rule attribution cleanup, licence policy and [live protocol checks](server/tests/conformance/DOX.md) and [approval races](server/bins/setjoind/DOX.md#verification).
- `sql/AGENTS.md` — [V001 and upgrades](sql/DOX.md#schema-truth-rule-post-collapse--arch-007), [V004 compliance holds](sql/DOX.md#rust-compliance-ediscovery-289), [V005 retirements](sql/DOX.md#v005-retired-entry-points), PL/pgSQL reducers, [MAM transactions](sql/DOX.md#rust-mam-data-transactions-311), [Drive history and checkouts](sql/DOX.md#drive-version-checkouts), [rule attribution and rescue](sql/DOX.md#rule-attribution-and-rescue), [policy replay](sql/DOX.md#policy-replay-and-protection), [auth and threat reducers](sql/DOX.md#authentication-and-threat-reducers), [live RLS coverage](sql/DOX.md#live-rls-coverage), [webhook and mail receipts](sql/DOX.md#rust-operation-receipts-v276) and pgTAP tests.
  - [V006 identity](sql/DOX.md#v006-identity-entry-points) and [V010 All Mail](sql/DOX.md#all-mail-v010).
  - Calendar [windows](sql/DOX.md#scheduling-windows) and [availability](server/crates/domains/jmap/DOX.md#personal-calendar-availability).
  - [V007 deleted-items retention](sql/DOX.md#deleted-items-retention-v007) — mailbox overrides, [session discovery](docs/ref/JMAP.md#deleted-items-recovery) and the [scheduled worker](server/crates/worker-adapters/DOX.md#deleted-items-sweep).
- [Personal role activation](webmail/DOX.md#admin-console-srcroutesadmin) — eligibility and approval states.
- `webmail/AGENTS.md` — SvelteKit, [drafts](webmail/DOX.md#inbox-workflows-902), [templates](webmail/DOX.md#organization-templates), [migration](webmail/DOX.md#personal-migration), [mailboxes](webmail/DOX.md#mailbox-transfers-and-folders), [sign-in](webmail/DOX.md#login-srcroutespagesvelte), [security](webmail/DOX.md#account-security-settings), [calendar](webmail/DOX.md#calendar-srcroutescalendarpagesvelte), [sync issues](webmail/DOX.md#personal-sync-issues-and-retries-756), [deleted](webmail/DOX.md#deleted-mail-recovery), [dates](webmail/DOX.md#i18n), [quarantine](webmail/DOX.md#quarantine-decisions), [retention](webmail/DOX.md#retention-settings), [delegated offline](webmail/DOX.md#delegated-offline-writes), [tasks/team](webmail/DOX.md#tasks-srcroutestaskspagesvelte), rule/admin previews, UI, Playwright.
  - [Outbound queue](webmail/DOX.md#admin-console-srcroutesadmin) — retry, bounce and delivery feedback.
  - [Browser evidence](webmail/e2e/DOX.md#evidence-review)
- `deploy/AGENTS.md` — systemd unit/socket templates, [OCI Compose admission](deploy/oci/README.md#start-and-verify-the-resident-service), installer/upgrader scripts, [configuration preflight](deploy/packages/README.md#configuration-preflight), [private signing settings](deploy/DOX.md#ownership-and-installer-contracts), [package directory modes](deploy/packages/README.md#package-directory-modes), [signed package activation and lineage](deploy/DOX.md#package-activation-778), lifecycle controller, and monitoring assets.
- `clients/AGENTS.md` — Electron desktop, shared client Rust crates and [client dependency checks](.github/CI-RUNNERS.md#client-dependency-checks).
- `docs/AGENTS.md` — documentation taxonomy, owners, [documentation checks](docs/DOX.md#documentation-checks), [First Core GA evidence](docs/verification/2026-12-20-first-core-ga-w6.md) and [application recovery](docs/guides/UPGRADE_RECOVERY.md).

Excluded: `node_modules/`, generated `build/`.
