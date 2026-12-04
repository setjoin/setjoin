# ADR: ARCH-041 — Pre-GA Zero-Legacy Cutover and Exchange-Style Admin Surface Switches

- **Status:** Accepted (Pre-GA simplification; supersedes transitional compatibility clauses in [ARCH-005](ARCH-005-asymmetric-jwt-jwks.md), [ARCH-007](ARCH-007-schema-baseline-collapse.md), [ARCH-019](ARCH-019-transactional-updater-recovery-boundary.md), [ARCH-020](ARCH-020-drive-effective-access-module.md), [ARCH-026](ARCH-026-per-command-rust-authority-transfer.md), [ARCH-027](ARCH-027-rust-front-door-gateway.md), [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md), [ARCH-035](ARCH-035-edge-tls-delegation-and-openapi-contract-strategy.md), [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), and [ARCH-039](ARCH-039-agent-access-door.md))
- **Date:** 2026-12-04

## Context

Setjoin has zero external production deployments prior to first GA, yet carries extensive multi-release compatibility bridges, frozen-Go bug-parity goldens and shims, pre-GA 365-day OpenAPI deprecation locks, dead SQL wrappers and columns, and 151 mixed `feature_toggles` keys inherited from incremental SaaS-style dark launches and Go-to-Rust migration waves. Maintaining backward compatibility with non-existent installations multiplies test permutations, preserves broken Go wire quirks (such as silent zero-value `PUT` overwrites), and exposes internal engineering flags in the Admin Portal.

## Decision

1. **One-Shot Canonical Cutover (Zero Legacy Shims Pre-GA):**
   - Delete all frozen-Go golden suites (`server/tests/conformance/*/goldens/`), Go-free adequacy and mutant scripts, Go wire-bug shims (`query_iterated_contract` silent truncation, `go_uuid` wrapper stripping, Go case-folding/HTML-escaping shims, `bare()` `about:blank` helpers), dead Go proxy code/metrics/env vars, legacy `api/openapi.yaml`, `server/pilot/` and `server/tools/schema-simulation/`, Release-N `setjoin-server`/`setjoin-auth` shims and `route-inventory.json` (`ARCH-037` jumps directly to single-binary `setjoind`), `PoolBackend::Legacy` (`deadpool-postgres`), `HS256` user JWT signing and dual-verification (`ARCH-005` becomes `ES256`-only while preserving active GuoMi `SM2` and Drive native HMAC), Webmail/client legacy shims (`db/offline.ts` IndexedDB queue, `PushHandlerStore`, `vault.unlockPassphrase`, retired desktop `src-tauri` code), and verified dead SQL compatibility wrappers, shadow rails (`drive_acl_shadow.sql`), `p_account_id` parameter exceptions, and dead columns (`users.webauthn_credentials`, `rules.user_id`).
   - Suspend `MIN_COMPAT_WINDOW_DAYS = 365` in `scripts/guards/check-edge-contract-breaking.py` until first GA, and finish with a clean `V001__baseline.sql` re-collapse plus `sql/_archive` removal once in-flight feature branches merge.

2. **Preserve Load-Bearing Infrastructure & Forward Roadmap Substrates:**
   - Retain shared Rust integration test helpers (`db_gate`, `fixture`, `harness`, `ports`, `dns_fake`, `ldap_fake`), `server/tools/bench-mark-read` (`ARCH-036`), `acme.rs` fail-closed startup refusal, active DB enum values (`"legacy:ad"`, `"legacy:ldap"`, Conditional Access `client_type = "legacy"`), and unwired forward-roadmap SQL substrates (`directory_group_authority`, `office_app_*`, `meeting_semantic_*`, `exchange_assessment_*`).

3. **Replace `feature_toggles` (151 Developer Flags) with Admin Surface Switches:**
   - Remove SaaS dark-launch, Go-pilot (`rust_inbox_list`, `rust_mark_read`), migration (`identity_model_v2`, `drive_node_acl_*`, `notify_decouple`), debug-log (`auth_log_*`), and micro-UX flags (`mail_search_builder`, `sender_control_center`, `newsletter_bundles`, `shared_mail_*`, `drive_history`, `assist`), hardcoding canonical paths ON.
   - Replace the generic `/admin/features` toggle dump with typed Exchange-style **Admin surface switches** across three categories: (a) **Protocols & External Access** (`imap`, `smtp_*`, `caldav`, `carddav`, `ldap_gal`, `agent_access`, SSO connectors — core protocols default `ON`), (b) **Optional Apps & Sidecar Workloads** (sidecar-free `drive`, `chat`, `tasks`, and `booking_pages` default `ON`; external-sidecar `meet*` and `office*` default `OFF` until provisioned/enabled), and (c) **Security, Threat & Compliance Policies** (standard mail auth/anti-spam/anti-phish/rate-limit defenses default `ON`; restrictive lockdowns and external-boundary openings such as `device_lockdown`, `disable_basic_auth`, `require_mfa`, `dengbao.sod_mode`, `rbac.jit`, `guest_accounts`, `meet.guest_access`, and `federation` default `OFF`). Built-in UX and rule-intelligence features ship always-ON without flags.

## Considered options

- **Retain two-release deprecation bridges and dark-launch micro-toggles pre-GA:** Rejected. Adds ongoing maintenance, test-matrix explosion, and dead fallback paths for zero existing production customers.

## Consequences

- Eliminates thousands of lines of compatibility shims, fixes broken frozen-Go update/error behaviors, aligns Admin Portal governance with on-premises Exchange expectations, and establishes first GA as the starting epoch for `oasdiff` API compatibility and named `YYYY.MM.PATCH` package/OCI release compatibility ([ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)).
