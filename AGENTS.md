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

## Orchestration priority and wave guardrails

- **Priority order:** Tier 1 Core & Exchange (auth, mail, JMAP/SQL/RLS, Exchange Open-Spec GA) → Tier 2 10-App suite & `MIT OR Apache-2.0` third-party sidecars ([ARCH-048](docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md)) → Tier 3 other work including Odoo/ERP rewrites.
- **Rolling 2-wave ceiling:** Cap total active Codex builders at 23 across 2 rolling waves (`<= 11` Wave A / `<= 12` Wave B). Pause new writers when `>= 3` finished branches await a serialized verification lane; resume at `<= 1`.
- **Serialized single-owner resources:** Reserve `sql/dbschema/V0xx` numbers centrally (never renumber merged migrations); one writer owns `webmail/src/lib/i18n/{en,zh,de}.ts` together; coordinate lockfiles, shared contracts, and `CONTEXT.md` from the lead.
- **Verification posture:** Authorized supplementary verification hosts may run rapid PG17/Rust/Webmail checks (`TZ=UTC`, `PGTZ=UTC`, `REQUIRE_DB=1`). GitHub-hosted Actions (`aggregate`, `browser-complete`, guards, PG17 CI) remain mandatory for merge-queue checks; PG18 target-profile qualification applies separately before Core GA claims.
- **Cross-family reviews:** Astra High for consequential plans/specs; Gemini Neon XHigh for high-risk SQL/RLS/authz/crypto/protocol/sidecar code; Codex Fast or Neon XHigh for routine UI/docs/catalog changes.

## Agent skills

- **Issue tracker, triage labels & domain docs:** GitHub issues via `gh`, five canonical triage roles, and single-context `CONTEXT.md` + `docs/adr/` rules ([skills.md](docs/agents/skills.md)).

## Child DOX Index

Read the owning child `AGENTS.md` for subtree details and DOX links:

- [CI runners](.github/CI-RUNNERS.md) — x86_64 builds, optional Beta builds, weekly database plans.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), workers, [PPTX version handoff](server/crates/domains/office/DOX.md#pptx-version-handoff-1068), Exchange, [MAPI ICS checkpoints](server/crates/http-wire/DOX.md#mapi-ics-checkpoints) and [OST permissions and conflicts](server/crates/http-adapters/DOX.md#mapi-ics-admission), and conformance.
- [Office offline edit journal](server/crates/domains/office/DOX.md#offline-edit-journal-p08-stage-a) — scoped recovery and reconnect checks under [Server](server/AGENTS.md).
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), workers, Exchange, [MAPI ICS checkpoints](server/crates/http-wire/DOX.md#mapi-ics-checkpoints) and [OST permissions and conflicts](server/crates/http-adapters/DOX.md#mapi-ics-admission), and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [screen sharing and remote control](server/crates/domains/recording/DOX.md#screen-sharing-and-remote-control), workers, Exchange, and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [directory presence](server/crates/domains/devices/DOX.md#directory-presence-g22-stage-a-1183), workers, Exchange, and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [channel history import](server/crates/domains/platform/DOX.md#channel-history-import), workers, Exchange, and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [team migration freeze gate](server/crates/domains/approvals/DOX.md#team-migration-freeze-gate), workers, Exchange, and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [mail merge dispatch](server/crates/domains/rules/DOX.md#mail-merge-dispatch), workers, Exchange, and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [offline Notes edits](server/crates/domains/notes/DOX.md#offline-page-edits-e06-1110), workers, Exchange, and conformance.
- [Server](server/AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](server/crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [mail merge dispatch](server/crates/domains/rules/DOX.md#mail-merge-dispatch), [contract PDF gate](server/crates/domains/office/DOX.md#contract-pdf-gate-b08-stage-a-1072), workers, Exchange, and conformance.
- [SQL](sql/AGENTS.md) — schema, migrations, PL/pgSQL reducers, RLS, pgTAP, and [auth reducers](sql/DOX.md#authentication-and-threat-reducers).
- [Webmail](webmail/AGENTS.md) — SvelteKit UI, inbox/admin/settings/calendar/tasks/offline workflows, Drive operations and sharing, [PdfSet](webmail/DOX.md#pdfset), and [Playwright e2e](webmail/e2e/AGENTS.md).
- [Deploy](deploy/AGENTS.md) — systemd, OCI Compose, install/upgrade, signed packages, lifecycle controller, and monitoring.
- [Clients](clients/AGENTS.md) — Electron desktop shell, shared Rust crates, and dependency checks.
- [Docs](docs/AGENTS.md) — documentation taxonomy, owners, GA evidence, and recovery guides.

Excluded: `node_modules/`, generated `build/`.
