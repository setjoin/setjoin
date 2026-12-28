# SetJoin Documentation

Start with the [program directory](agents/PROGRAM_STATUS.md) for current ownership and [First Core GA progress](agents/PROGRAM_STATUS.md#first-core-ga). [GitHub](https://github.com/setjoin/setjoin/issues) holds the specs, tickets and acceptance criteria. Use the [glossary](../CONTEXT.md) for terminology and [Decisions](#decisions) for rationale.

## For operators

| Document | What it covers |
|----------|---------------|
| [Single-node setup](guides/SINGLE_NODE_SETUP.md) | Start here for a fresh systemd host, service checks and the first Core GA target |
| [High-availability planning](guides/HA_OVERVIEW.md) | Alternative topologies and failover planning |
| [Build and verification](guides/VERIFICATION_COMMANDS.md#development-build) | Local source build, focused protocol checks and a [dated development run](guides/VERIFICATION_COMMANDS.md#development-run-on-2026-12-16) |
| [Unified deployment-readiness rehearsal](guides/UNIFIED_DEPLOYMENT_READINESS.md) | Three-stack test procedure and package evidence. The July 2026 run is historical |
| [Application recovery](guides/UPGRADE_RECOVERY.md) | Incident handling, the V333 upgrade checks and PostgreSQL WAL/PITR |
| [Isolated restore rehearsal](guides/RESTORE_REHEARSAL.md) | Backup verification, separate-cluster restore and snapshot evidence |
| [DNSSEC + DANE Setup](guides/DNSSEC_DANE_SETUP.md) | DNSSEC signing and DANE TLSA record configuration |
| [M365 Migration](guides/M365_MIGRATION.md) | Microsoft 365 → SetJoin migration guide |
| [Upgrade Guide](guides/UPGRADE.md) | Server upgrade runbook |
| [Compliance](compliance/WORM_COMPLIANCE.md) | WORM immutability (SEC 17a-4(f), FINRA, CFTC, MiFID II) |
| [Email security](ref/SECURITY.md) | Phase 7 history, [outbound DLP](ref/SECURITY.md#dlp-79) and [current protocol checks](ref/SECURITY.md#testing) |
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

For durable technical decisions, follow the [ADR directory](adr/). Both records numbered ARCH-012 are accepted. Cite the title and path to disambiguate them.

| Decision | What it establishes |
| --- | --- |
| [ARCH-002 · Shared Database Architecture](adr/ARCH-002-shared-db-architecture.md) | Shared database for authentication and mail |
| [ARCH-012 · Approvals adopt native RLS on a second (user-keyed) principal as the first user-scoped increment of the native-RLS-backstop program](adr/ARCH-012-approval-native-rls-user-principal.md) | User-scoped access to approvals |
| [ARCH-012 · offline-core: one app-agnostic encrypted-store substrate (guard-core stays security-only)](adr/ARCH-012-offline-core-app-agnostic-store.md) | The native offline storage boundary |
| [ARCH-019 · Transactional updater and recovery](adr/ARCH-019-transactional-updater-recovery-boundary.md) | Superseded by [ARCH-042](adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md). Check [W4](https://github.com/setjoin/setjoin/issues/801) for delivery. |
| [ARCH-039 · Agent Access Door](adr/ARCH-039-agent-access-door.md) | Delegated actions, confirmation and auditing |
| [ARCH-048 · Ten-App Suite, Sidecar Engines and Exchange Clean Room](adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md) | Scheme B naming, PdfSet safeguards, Office engine qualification, the default-OFF catalog and Exchange GA evidence |
| [ARCH-049 · Single-DB Native Setjoin ERP, `CompanyTx` and Jurisdiction Packs](adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md) | Single PG DB ERP, zero LGPL/Odoo runtime, `CompanyTx` + `FORCE RLS`, native suite reuse, US/EU + default CN packs, Waves 1–4 |
| [DES-005 · SMTP Outbound Auth](adr/DES-005-smtp-outbound-auth.md) | Accepted |

### Historical issue numbers

The [initial public revision](https://github.com/setjoin/setjoin/tree/bbd3123de970acfa24cbd8e30df2fe15d45e9ee4/docs/adr) retained October 2026 references from the private tracker. A matching number in the public tracker can point to unrelated work. Use the migration note in the public issue to establish a mapping.

| Original reference | How to follow it |
| --- | --- |
| [ARCH-026](adr/ARCH-026-per-command-rust-authority-transfer.md) · `#191` | The footer of [Exchange-first #1](https://github.com/setjoin/setjoin/issues/1) identifies the original product spec. Its 2026-10-29 note calls `#209` and `#210–#217` private tracker references. [Public #191](https://github.com/setjoin/setjoin/issues/191) is a Drive worker ticket migrated from `#409`. |
| ARCH-026 · `#210`, [ARCH-027](adr/ARCH-027-rust-front-door-gateway.md) · `#220`, and their shared spec `#209` | Preserve the original numbers. No public mapping was confirmed. [Public #209](https://github.com/setjoin/setjoin/issues/209) covers CardDAV and came from `#427`. The later [rewrite map #24](https://github.com/setjoin/setjoin/issues/24) led to [spec #25](https://github.com/setjoin/setjoin/issues/25). |
| [ARCH-028](adr/ARCH-028-rust-replaces-go-reducers-stay.md) · `#209`, `#214` and `#217` | The spec, mark-read transfer and benchmark references have no confirmed public mapping. [#22](https://github.com/setjoin/setjoin/issues/22) also mentions the private `#217` and `#220` probes. The later closure note links to [public #142](https://github.com/setjoin/setjoin/issues/142), delivered by [#579](https://github.com/setjoin/setjoin/pull/579). |

## Design specs

GitHub holds current specs and acceptance criteria. The [design notes](design/) record earlier proposals.

## Chinese documentation

[中文文档](zh/README.md) includes the [deployment guide](zh/deployment-guide.md), [FAQ](zh/faq.md) and [platform assessment](zh/xinchuang-overview.md).

## Retired material

Internal planning, review, and migration-era verification ledgers were removed from
this repository during the [public transition](https://github.com/setjoin/setjoin/issues/337) and [ledger cleanup](https://github.com/setjoin/setjoin/pull/785) for [#774](https://github.com/setjoin/setjoin/issues/774). They included `retired-docs:superpowers/`, historical
JSON verification/coverage/shard ledgers under `docs/verification/`, the agent-context
archive, and custom ledger-parsing scripts/harnesses. Citations of the form
`retired-docs:<path>` in code comments and documents are historical labels and do
not resolve. `docs/verification/` retains guard inputs and dated evidence
(`changed-coverage-exclusions.json`, `meet-m0-corpus.json`,
`2026-09-20-meet-renderer-qualification.md`, `2026-08-03-drive-acl-authorization-sites.tsv`,
and the August 2026 updater and continuity records).
