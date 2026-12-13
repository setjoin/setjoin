# SetJoin Documentation

## For operators

| Document | What it covers |
|----------|---------------|
| [Deployment Guide](guides/HA_OVERVIEW.md) | High-availability deployment architecture and setup |
| [Unified deployment-readiness rehearsal](guides/UNIFIED_DEPLOYMENT_READINESS.md) | Reusable three-stack Guest, Identity, Federation, Native-RLS, DR, browser, and cleanup verification; the July 2026 run is complete |
| [Application recovery](guides/UPGRADE_RECOVERY.md) | Incident handling, the V333 upgrade checks and PostgreSQL WAL/PITR |
| [Isolated restore rehearsal](guides/RESTORE_REHEARSAL.md) | Backup verification, separate-cluster restore and snapshot evidence |
| [DNSSEC + DANE Setup](guides/DNSSEC_DANE_SETUP.md) | DNSSEC signing and DANE TLSA record configuration |
| [M365 Migration](guides/M365_MIGRATION.md) | Microsoft 365 → SetJoin migration guide |
| [Upgrade Guide](guides/UPGRADE.md) | Server upgrade runbook |
| [Compliance](compliance/WORM_COMPLIANCE.md) | WORM immutability (SEC 17a-4(f), FINRA, CFTC, MiFID II) |
| [Security Features](ref/SECURITY.md) | Complete email security reference |
| [Webmail Reference](ref/WEBMAIL.md) | Webmail feature reference |

## For developers

| Document | What it covers |
|----------|---------------|
| [Architecture](architecture.md) | System diagram, technology choices, data flows |
| [Phases](phases.md) | Historical master phase ledger with dependency ordering |
| [Standards: DB Security](standards/DATABASE_SECURITY.md) | Enforced 4-rule query security standard |
| [Standards: Input Validation](standards/INPUT_VALIDATION.md) | Form validation patterns and limits |
| [Standards: Dependencies](standards/DEPENDENCIES.md) | Dependency policy and upgrade rules |
| [Feature registry and focused architecture checks](guides/FEATURE_REGISTRY_DEVELOPMENT.md) | Route/app/worker/feature/native recipes, V183+ generation, N-1 rollback, evidence, and timing gates |
| [JMAP Reference](ref/JMAP.md) | RFC 8620/8621 compliance and wire format |
| [LDAP Identity](ref/LDAP_IDENTITY.md) | Identity source modes, AD sync, field ownership |
| [Crash Recovery](ref/CRASH_RECOVERY.md) | Startup recovery procedure |
| [Rules Engine](ref/RULES.md) | Condition grammar, action catalog, execution order |
| [Error Codes](reducer-error-codes.md) | PL/pgSQL ERRCODE + HINT contract |
| [Quarantine](ref/QUARANTINE.md) | Virus quarantine architecture |

## For auditors

| Document | What it covers |
|----------|---------------|
| [Audit: Architecture](audit/architecture-review.md) | Deferred architecture items |
| [Audit: Bugs](audit/bug-audit.md) | Consolidated bug audit |
| [Audit: Benchmarks](audit/benchmarks.md) | Performance baselines |
| [Historical U5–U8 evidence](verification/2026-08-02-transactional-continuity-u5-u8.md) | Retired client rewind experiment and its open hardware holds |

## Decisions

| Document | Status |
|----------|--------|
| [ARCH-002: Shared DB Architecture](adr/ARCH-002-shared-db-architecture.md) | Accepted |
| [DES-005: SMTP Outbound Auth](adr/DES-005-smtp-outbound-auth.md) | Accepted |

## Design specs

Organized by domain in [design/](design/).

## Chinese documentation

[中文文档](zh/README.md) — admin console guide, deployment, compliance, security, FAQ.

## Retired material

Internal planning, review, and migration-era verification ledgers were removed from
this repository (#555, #774 / `ARCH-042`): `retired-docs:superpowers/`, historical
JSON verification/coverage/shard ledgers under `docs/verification/`, the agent-context
archive, and custom ledger-parsing scripts/harnesses. Citations of the form
`retired-docs:<path>` in code comments and documents are historical labels and do
not resolve. `docs/verification/` keeps only active guard/qualification inputs
(`changed-coverage-exclusions.json`, `meet-m0-corpus.json`,
`2026-09-20-meet-renderer-qualification.md`, `2026-08-03-drive-acl-authorization-sites.tsv`,
and `2026-08-01`/`2026-08-02` upgrade docs).
